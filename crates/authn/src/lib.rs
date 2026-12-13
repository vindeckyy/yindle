//! Authentication — HTTP `Authorization` parsing, PAM-first credential
//! verification with hardened shadow fallback, and extensible Bearer/OAuth
//! token verification (`scheduler/auth.c`).
//!
//! - `Basic` credentials decode `Authorization: Basic base64(user:pass)`,
//!   strictly validate username syntax (`[A-Za-z0-9._-]`, <= 256 bytes, no
//!   leading `+`/`-`, no C0/C1 control characters), and verify via PAM
//!   (`libpam.so.0`, default service `"cups"`) when available.
//! - Shadow fallback (`PamOrShadow`) runs ONLY when PAM is genuinely absent
//!   (`PamOutcome::Unavailable`), logs every fallback, and NEVER runs on
//!   `PamOutcome::Denied` or `PamOutcome::LoadFailed`.
//! - After PAM authentication, the canonical `PAM_USER` identity is used for
//!   round-trip UID-verified group resolution (`sys::resolve_user_by_name`);
//!   shadow authentication uses UID-consistent `sys::check_password_with_identity`.
//! - `Bearer` tokens delegate to a caller-supplied [`TokenVerifier`] (for
//!   enterprise `OAuth2`/OIDC integration).
//! - [`Credentials`] redacts its `secret` field in `Debug` output, scrubs
//!   `secret` on drop, and intentionally does not derive `PartialEq`/`Eq`
//!   (avoiding non-constant-time secret comparisons).

use base64::Engine;
use std::fmt;
use std::sync::Arc;

struct ZeroizeGuard(Vec<u8>);

impl Drop for ZeroizeGuard {
    fn drop(&mut self) {
        sys::zeroize_vec(&mut self.0);
    }
}

/// Decoded HTTP `Authorization` credentials.
///
/// Scrubs `secret` in memory via volatile writes (`sys::zeroize_string`) when
/// dropped and intentionally omits `PartialEq`/`Eq` so secret values cannot
/// accidentally be compared non-constant-time (CS-06, CRYPTO-44).
#[derive(Clone)]
pub struct Credentials {
    /// Auth scheme: `Basic`, `Bearer`, `Negotiate`, …
    pub scheme: String,
    /// Username (`Basic`) or empty (`Bearer`/`Negotiate`).
    pub user: String,
    /// Password (`Basic`) or raw token (`Bearer`/`Negotiate`) — always redacted
    /// in `Debug` output and zeroized on drop.
    pub secret: String,
}

impl Drop for Credentials {
    fn drop(&mut self) {
        sys::zeroize_string(&mut self.secret);
    }
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credentials")
            .field("scheme", &self.scheme)
            .field("user", &self.user)
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

/// Configured backend strategy for verifying `Basic` username/password pairs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthBackend {
    /// Try PAM (`service`, e.g. `"cups"`) first; fall back to local shadow
    /// verification ONLY when `libpam` is genuinely absent (`PamOutcome::Unavailable`),
    /// logging every fallback. Explicit PAM denials (`PamOutcome::Denied`) and
    /// transient/hard load failures (`PamOutcome::LoadFailed`) fail closed and
    /// NEVER fall back to shadow (AUTH-02).
    PamOrShadow {
        /// PAM service name (usually `"cups"`).
        service: String,
    },
    /// Require PAM authentication; never fall back to shadow.
    PamOnly {
        /// PAM service name (usually `"cups"`).
        service: String,
    },
    /// Verify directly against `/etc/shadow` via `sys::check_password_with_identity`.
    ShadowOnly,
}

impl Default for AuthBackend {
    fn default() -> Self {
        Self::PamOrShadow {
            service: "cups".to_string(),
        }
    }
}

/// Verified user identity returned by a [`TokenVerifier`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedIdentity {
    /// Authenticated username / subject.
    pub user: String,
    /// Group memberships associated with the token/user.
    pub groups: Vec<String>,
}

/// Validate a `user` claim from a [`VerifiedIdentity`]: must pass
/// [`sys::is_valid_username`] (`[A-Za-z0-9._-]`, non-empty, <= 256 bytes, no
/// leading `+`/`-`, no `@`/whitespace/controls) and must not collide with
/// reserved CUPS authorization tokens (`valid-user`, `all`) (CRYPTO-31).
fn is_valid_verified_user(user: &str) -> bool {
    sys::is_valid_username(user)
        && !user.eq_ignore_ascii_case("valid-user")
        && !user.eq_ignore_ascii_case("all")
}

/// Validate a single group entry from a [`VerifiedIdentity`] (CRYPTO-31).
fn is_valid_verified_group(group: &str) -> bool {
    sys::is_valid_username(group)
}

impl VerifiedIdentity {
    /// Returns `true` iff both `self.user` and every entry in `self.groups`
    /// satisfy Yindle's strict identity validation rules (CRYPTO-31).
    #[must_use]
    pub fn is_valid(&self) -> bool {
        is_valid_verified_user(&self.user) && self.groups.iter().all(|g| is_valid_verified_group(g))
    }
}

/// Enterprise extensibility hook for validating `Authorization: Bearer <token>`
/// credentials (e.g., `OAuth2` token introspection or OIDC JWT verification).
pub trait TokenVerifier: Send + Sync {
    /// Validate a Bearer token and return the authenticated identity if valid.
    fn verify_bearer(&self, token: &str) -> Option<VerifiedIdentity>;
}

/// Callback invoked whenever `AuthBackend::PamOrShadow` falls back to
/// `/etc/shadow` because `libpam` is genuinely absent (`ENOENT`) (AUTH-02).
pub type ShadowFallbackLogger = dyn Fn(&str, &str) + Send + Sync;

/// Default shadow-fallback logger emitting a warning to `stderr` (never logs
/// any password or secret).
fn log_shadow_fallback_default(service: &str, user: &str) {
    let clean_svc: String = service
        .chars()
        .filter(|c| !c.is_control())
        .take(64)
        .collect();
    eprintln!(
        "WARN authn: PAM library absent for service '{clean_svc}'; falling back to /etc/shadow for user '{user}'"
    );
}

/// Expected HTTP authentication scheme policy enforced before credential verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthSchemePolicy {
    /// Accept only HTTP `Basic` credentials.
    BasicOnly,
    /// Accept only HTTP `Bearer` tokens.
    BearerOnly,
    /// Accept `Basic` credentials, or `Bearer` tokens when a [`TokenVerifier`] is attached.
    Auto,
    /// Reject all `Authorization` schemes (e.g. unimplemented `Negotiate` or `None`).
    RejectAll,
}

/// Configurable authentication engine combining local `Basic` auth (PAM/shadow)
/// with an optional enterprise [`TokenVerifier`] for `Bearer` tokens.
#[derive(Clone)]
pub struct Authenticator {
    backend: AuthBackend,
    token_verifier: Option<Arc<dyn TokenVerifier>>,
    fallback_logger: Option<Arc<ShadowFallbackLogger>>,
}

impl fmt::Debug for Authenticator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Authenticator")
            .field("backend", &self.backend)
            .field("has_token_verifier", &self.token_verifier.is_some())
            .field("has_fallback_logger", &self.fallback_logger.is_some())
            .finish()
    }
}

impl Default for Authenticator {
    fn default() -> Self {
        Self::new(AuthBackend::default())
    }
}

impl Authenticator {
    /// Create a new `Authenticator` using `backend` for Basic authentication.
    #[must_use]
    pub fn new(backend: AuthBackend) -> Self {
        Self {
            backend,
            token_verifier: None,
            fallback_logger: None,
        }
    }

    /// Attach a [`TokenVerifier`] for `Authorization: Bearer` tokens.
    #[must_use]
    pub fn with_token_verifier(mut self, verifier: Arc<dyn TokenVerifier>) -> Self {
        self.token_verifier = Some(verifier);
        self
    }

    /// Attach a custom logger invoked on every `/etc/shadow` fallback in
    /// [`AuthBackend::PamOrShadow`] mode (AUTH-02). When omitted, a warning is
    /// logged to `stderr`.
    #[must_use]
    pub fn with_shadow_fallback_logger(mut self, logger: Arc<ShadowFallbackLogger>) -> Self {
        self.fallback_logger = Some(logger);
        self
    }

    /// Currently configured `Basic` auth backend.
    #[must_use]
    pub fn backend(&self) -> &AuthBackend {
        &self.backend
    }

    /// Returns `true` when a [`TokenVerifier`] is configured for `Bearer` auth.
    #[must_use]
    pub fn has_token_verifier(&self) -> bool {
        self.token_verifier.is_some()
    }

    /// Verify `creds` and return `(username, groups)` on success.
    #[must_use]
    pub fn authenticate(&self, creds: &Credentials) -> Option<(String, Vec<String>)> {
        self.authenticate_for(creds, AuthSchemePolicy::Auto)
    }

    fn invoke_shadow_fallback_logger(&self, service: &str, user: &str) {
        if let Some(ref logger) = self.fallback_logger {
            logger(service, user);
        } else {
            log_shadow_fallback_default(service, user);
        }
    }

    /// Verify `creds` while strictly enforcing `policy`, returning `(username, groups)`
    /// only if the presented scheme is permitted by `policy` and verifies cleanly.
    #[must_use]
    pub fn authenticate_for(
        &self,
        creds: &Credentials,
        policy: AuthSchemePolicy,
    ) -> Option<(String, Vec<String>)> {
        self.authenticate_for_with_rhost(creds, policy, None)
    }

    /// Like [`Self::authenticate_for`], additionally forwarding an optional client
    /// remote host (`PAM_RHOST`) to PAM modules such as `pam_access`/`pam_faillock`.
    #[must_use]
    pub fn authenticate_for_with_rhost(
        &self,
        creds: &Credentials,
        policy: AuthSchemePolicy,
        rhost: Option<&str>,
    ) -> Option<(String, Vec<String>)> {
        let scheme_allowed = match policy {
            AuthSchemePolicy::BasicOnly => creds.scheme.eq_ignore_ascii_case("basic"),
            AuthSchemePolicy::BearerOnly => creds.scheme.eq_ignore_ascii_case("bearer"),
            AuthSchemePolicy::Auto => {
                creds.scheme.eq_ignore_ascii_case("basic")
                    || (self.token_verifier.is_some()
                        && creds.scheme.eq_ignore_ascii_case("bearer"))
            }
            AuthSchemePolicy::RejectAll => false,
        };
        if !scheme_allowed {
            return None;
        }
        if creds.scheme.eq_ignore_ascii_case("basic") {
            authenticate_basic_with_ops(
                &creds.user,
                &creds.secret,
                &self.backend,
                |svc, u, p| sys::pam_authenticate_with_rhost(svc, u, p, rhost),
                sys::check_password_with_identity,
                sys::resolve_user_by_name,
                |svc, u| self.invoke_shadow_fallback_logger(svc, u),
            )
        } else {
            authenticate_with(creds, &self.backend, self.token_verifier.as_deref())
        }
    }
}

/// Parse an HTTP `Authorization` header value.
///
/// For `Basic` headers, validates the decoded username against
/// [`sys::is_valid_username`] (`[A-Za-z0-9._-]`, <= 256 bytes, no leading
/// `+`/`-`, no C0/C1 control characters including CR/LF/NUL) (NSS-02 / PAM-USER-01).
#[must_use]
pub fn parse(header: &str) -> Option<Credentials> {
    let trimmed = header.trim();
    let (scheme, rest) = trimmed.split_once(|c: char| c.is_ascii_whitespace())?;
    let param = rest.trim();
    if scheme.eq_ignore_ascii_case("basic") {
        let dec = ZeroizeGuard(
            base64::engine::general_purpose::STANDARD
                .decode(param)
                .ok()?,
        );
        let s = std::str::from_utf8(&dec.0).ok()?;
        let (u, p) = s.split_once(':')?;
        if !sys::is_valid_username(u) || p.contains('\0') {
            return None;
        }
        Some(Credentials {
            scheme: "Basic".into(),
            user: u.to_string(),
            secret: p.to_string(),
        })
    } else {
        // Bearer/Negotiate: token only, no local password.
        Some(Credentials {
            scheme: scheme.to_string(),
            user: String::new(),
            secret: param.to_string(),
        })
    }
}

/// Verify `Basic` `(user, password)` against `backend`, returning
/// `(canonical_username, unix_groups)` on success.
#[must_use]
pub fn authenticate_basic(
    user: &str,
    password: &str,
    backend: &AuthBackend,
) -> Option<(String, Vec<String>)> {
    authenticate_basic_with_rhost(user, password, backend, None)
}

/// Like [`authenticate_basic`], additionally forwarding an optional `PAM_RHOST`
/// client address/hostname to PAM.
#[must_use]
pub fn authenticate_basic_with_rhost(
    user: &str,
    password: &str,
    backend: &AuthBackend,
    rhost: Option<&str>,
) -> Option<(String, Vec<String>)> {
    authenticate_basic_with_ops(
        user,
        password,
        backend,
        |svc, u, p| sys::pam_authenticate_with_rhost(svc, u, p, rhost),
        sys::check_password_with_identity,
        sys::resolve_user_by_name,
        log_shadow_fallback_default,
    )
}

fn authenticate_basic_with_ops<FPam, FShadow, FResolve, FLogFallback>(
    user: &str,
    password: &str,
    backend: &AuthBackend,
    pam_fn: FPam,
    shadow_fn: FShadow,
    resolve_fn: FResolve,
    on_shadow_fallback: FLogFallback,
) -> Option<(String, Vec<String>)>
where
    FPam: Fn(&str, &str, &str) -> sys::PamOutcome,
    FShadow: Fn(&str, &str) -> Option<sys::ResolvedUser>,
    FResolve: Fn(&str) -> Option<sys::ResolvedUser>,
    FLogFallback: Fn(&str, &str),
{
    if !sys::is_valid_username(user) || password.is_empty() || password.contains('\0') {
        return None;
    }
    let resolved = match backend {
        AuthBackend::PamOrShadow { service } => match pam_fn(service, user, password) {
            sys::PamOutcome::Authenticated(canonical) => {
                if !sys::is_valid_username(&canonical) {
                    return None;
                }
                resolve_fn(&canonical)?
            }
            sys::PamOutcome::Denied(_) | sys::PamOutcome::LoadFailed => return None,
            sys::PamOutcome::Unavailable => {
                on_shadow_fallback(service, user);
                shadow_fn(user, password)?
            }
        },
        AuthBackend::PamOnly { service } => match pam_fn(service, user, password) {
            sys::PamOutcome::Authenticated(canonical) => {
                if !sys::is_valid_username(&canonical) {
                    return None;
                }
                resolve_fn(&canonical)?
            }
            sys::PamOutcome::Denied(_)
            | sys::PamOutcome::Unavailable
            | sys::PamOutcome::LoadFailed => return None,
        },
        AuthBackend::ShadowOnly => shadow_fn(user, password)?,
    };
    Some((resolved.name, resolved.groups))
}

/// Verify `creds` using `backend` (for `Basic`) and optional `token_verifier`
/// (for `Bearer`), returning `(username, groups)` on success.
#[must_use]
pub fn authenticate_with(
    creds: &Credentials,
    backend: &AuthBackend,
    token_verifier: Option<&dyn TokenVerifier>,
) -> Option<(String, Vec<String>)> {
    if creds.scheme.eq_ignore_ascii_case("basic") {
        authenticate_basic(&creds.user, &creds.secret, backend)
    } else if creds.scheme.eq_ignore_ascii_case("bearer") {
        if creds.secret.is_empty() {
            return None;
        }
        let id = token_verifier?.verify_bearer(&creds.secret)?;
        if !id.is_valid() {
            return None;
        }
        Some((id.user, id.groups))
    } else {
        None
    }
}

/// Verify `creds` strictly under `policy`, rejecting any scheme not permitted by
/// `policy` BEFORE invoking PAM/shadow or the Bearer verifier.
#[must_use]
pub fn authenticate_with_policy(
    creds: &Credentials,
    backend: &AuthBackend,
    token_verifier: Option<&dyn TokenVerifier>,
    policy: AuthSchemePolicy,
) -> Option<(String, Vec<String>)> {
    let scheme_allowed = match policy {
        AuthSchemePolicy::BasicOnly => creds.scheme.eq_ignore_ascii_case("basic"),
        AuthSchemePolicy::BearerOnly => creds.scheme.eq_ignore_ascii_case("bearer"),
        AuthSchemePolicy::Auto => {
            creds.scheme.eq_ignore_ascii_case("basic")
                || (token_verifier.is_some() && creds.scheme.eq_ignore_ascii_case("bearer"))
        }
        AuthSchemePolicy::RejectAll => false,
    };
    if !scheme_allowed {
        return None;
    }
    authenticate_with(creds, backend, token_verifier)
}

/// Verify credentials using the default backend (`PAM` `"cups"` with safe
/// shadow fallback when PAM is genuinely absent) and return `(username, groups)`.
#[must_use]
pub fn authenticate(creds: &Credentials) -> Option<(String, Vec<String>)> {
    authenticate_with(creds, &AuthBackend::default(), None)
}

/// Escape an RFC 7230 / RFC 7617 quoted-string parameter value, stripping CR/LF
/// and ASCII control characters to prevent HTTP response header injection.
fn escape_quoted_param(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        if ch.is_ascii_control() {
            continue;
        }
        if ch == '\\' || ch == '"' {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

/// `Basic realm="…"` challenge for a `401 Unauthorized` `WWW-Authenticate` header.
///
/// Escapes `\` and `"` and strips CR/LF and control characters from `realm`.
#[must_use]
pub fn basic_challenge(realm: &str) -> String {
    let escaped = escape_quoted_param(realm);
    format!("Basic realm=\"{escaped}\"")
}

/// `Bearer realm="…"` (with optional `scope="…"`) challenge for a `401` header.
///
/// Escapes `\` and `"` and strips CR/LF and control characters from `realm` and `scope`.
#[must_use]
pub fn bearer_challenge(realm: &str, scope: Option<&str>) -> String {
    let escaped_realm = escape_quoted_param(realm);
    match scope.filter(|s| !s.is_empty()) {
        Some(sc) => {
            let escaped_scope = escape_quoted_param(sc);
            format!("Bearer realm=\"{escaped_realm}\", scope=\"{escaped_scope}\"")
        }
        None => format!("Bearer realm=\"{escaped_realm}\""),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    struct StaticBearerVerifier {
        expected_token: String,
        identity: VerifiedIdentity,
    }

    impl TokenVerifier for StaticBearerVerifier {
        fn verify_bearer(&self, token: &str) -> Option<VerifiedIdentity> {
            if token == self.expected_token {
                Some(self.identity.clone())
            } else {
                None
            }
        }
    }

    #[allow(clippy::unnecessary_wraps)]
    fn mock_resolved(u: &str) -> Option<sys::ResolvedUser> {
        Some(sys::ResolvedUser {
            name: u.to_string(),
            uid: 1000,
            gid: 1000,
            groups: vec![u.to_string(), "lpadmin".to_string()],
        })
    }

    #[test]
    fn credentials_debug_redacts_secret() {
        let creds = Credentials {
            scheme: "Basic".into(),
            user: "alice".into(),
            secret: "super-secret-password-999".into(),
        };
        let dbg = format!("{creds:?}");
        assert!(dbg.contains("alice"));
        assert!(dbg.contains("Basic"));
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("super-secret-password-999"));
        // Verify Clone still works without derived PartialEq/Eq (CS-06).
        let cloned = creds.clone();
        assert_eq!(cloned.scheme, "Basic");
        assert_eq!(cloned.user, "alice");
    }

    #[test]
    fn parse_basic_bearer_and_malformed_headers() {
        // Basic alice:s3cr3t -> base64 "YWxpY2U6czNjcjN0"
        let b64 = base64::engine::general_purpose::STANDARD.encode("alice:s3cr3t");
        let creds = parse(&format!("Basic {b64}")).unwrap();
        assert_eq!(creds.scheme, "Basic");
        assert_eq!(creds.user, "alice");
        assert_eq!(creds.secret, "s3cr3t");

        // Case-insensitive scheme + colon inside password + allowed username chars `._-`
        let b64_colon = base64::engine::general_purpose::STANDARD.encode("bob.smith_1-a:p@ss:w0rd");
        let creds2 = parse(&format!("  bAsIc   {b64_colon}  ")).unwrap();
        assert_eq!(creds2.user, "bob.smith_1-a");
        assert_eq!(creds2.secret, "p@ss:w0rd");

        // Bearer and Negotiate
        let bearer = parse("Bearer eyJhbGciOiJIUzI1NiJ9.tok").unwrap();
        assert_eq!(bearer.scheme, "Bearer");
        assert_eq!(bearer.user, "");
        assert_eq!(bearer.secret, "eyJhbGciOiJIUzI1NiJ9.tok");

        let neg = parse("Negotiate YIIF...").unwrap();
        assert_eq!(neg.scheme, "Negotiate");
        assert_eq!(neg.secret, "YIIF...");

        // Malformed inputs & NSS-02 / PAM-USER-01 invalid usernames
        assert!(parse("").is_none());
        assert!(parse("Basic").is_none());
        assert!(parse("Basic   ").is_none());
        assert!(parse("Basic !!!not-base64!!!").is_none());
        let no_colon = base64::engine::general_purpose::STANDARD.encode("nocolon");
        assert!(parse(&format!("Basic {no_colon}")).is_none());
        let with_nul = base64::engine::general_purpose::STANDARD.encode("alice:bad\0pass");
        assert!(parse(&format!("Basic {with_nul}")).is_none());
        let bad_utf8 = base64::engine::general_purpose::STANDARD.encode([0xff, 0xfe, b':', b'a']);
        assert!(parse(&format!("Basic {bad_utf8}")).is_none());

        for bad_user in [
            "",
            "+root",
            "-root",
            "alice\r\nbob",
            "alice\nbob",
            "alice\x00bob",
            "alice\x1fbob",
            "alice\x7fbob",
            "alice\u{0085}bob",
            "alice bob",
            "alice/bob",
            &"a".repeat(257),
        ] {
            let encoded =
                base64::engine::general_purpose::STANDARD.encode(format!("{bad_user}:pw"));
            assert!(
                parse(&format!("Basic {encoded}")).is_none(),
                "expected Basic username {bad_user:?} to be rejected"
            );
        }
    }

    #[test]
    fn challenge_escaping_blocks_header_and_quote_injection() {
        assert_eq!(basic_challenge("CUPS"), "Basic realm=\"CUPS\"");
        assert_eq!(
            basic_challenge("Corp \"Print\" \\ Lab\r\nX-Injected: evil\x00"),
            "Basic realm=\"Corp \\\"Print\\\" \\\\ LabX-Injected: evil\""
        );
        assert_eq!(bearer_challenge("CUPS", None), "Bearer realm=\"CUPS\"");
        assert_eq!(
            bearer_challenge("CUPS \"Prod\"\r\n", Some("print:admin \"all\"\n")),
            "Bearer realm=\"CUPS \\\"Prod\\\"\", scope=\"print:admin \\\"all\\\"\""
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn basic_auth_backend_dispatch_pam_identity_and_fail_closed_on_load_failed() {
        use std::cell::Cell;

        let fallback_log: Mutex<Vec<(String, String)>> = Mutex::new(Vec::new());
        let record_fallback = |svc: &str, u: &str| {
            fallback_log
                .lock()
                .unwrap()
                .push((svc.to_string(), u.to_string()));
        };
        let shadow_calls = Cell::new(0usize);
        let pam_calls = Cell::new(0usize);
        let resolve_calls = Cell::new(0usize);
        let spy_shadow = |u: &str, p: &str| {
            shadow_calls.set(shadow_calls.get() + 1);
            (p == "pw").then(|| mock_resolved(u)).flatten()
        };
        let spy_pam_unavail = |_: &str, _: &str, _: &str| {
            pam_calls.set(pam_calls.get() + 1);
            sys::PamOutcome::Unavailable
        };
        let spy_resolve = |u: &str| {
            resolve_calls.set(resolve_calls.get() + 1);
            mock_resolved(u)
        };

        // 1. PamOrShadow: PAM Authenticated -> uses canonical PAM_USER (PAM-ID-01)
        //    for BOTH group lookup and returned identity, never calls shadow.
        let res = authenticate_basic_with_ops(
            "alice",
            "pw",
            &AuthBackend::default(),
            |svc, u, p| {
                assert_eq!(svc, "cups");
                assert_eq!(u, "alice");
                assert_eq!(p, "pw");
                sys::PamOutcome::Authenticated("alice_corp".into())
            },
            spy_shadow,
            |canonical| {
                assert_eq!(canonical, "alice_corp");
                spy_resolve(canonical)
            },
            record_fallback,
        );
        assert_eq!(
            res,
            Some((
                "alice_corp".into(),
                vec!["alice_corp".into(), "lpadmin".into()]
            ))
        );
        assert_eq!(shadow_calls.get(), 0);
        assert_eq!(resolve_calls.get(), 1);
        assert!(fallback_log.lock().unwrap().is_empty());

        // 1b. PAM returns invalid canonical username -> rejected fail-closed.
        let res_bad_canon = authenticate_basic_with_ops(
            "alice",
            "pw",
            &AuthBackend::default(),
            |_, _, _| sys::PamOutcome::Authenticated("bad\nuser".into()),
            spy_shadow,
            spy_resolve,
            record_fallback,
        );
        assert!(res_bad_canon.is_none());
        assert_eq!(shadow_calls.get(), 0);
        assert_eq!(resolve_calls.get(), 1);

        // 1c. PAM succeeds, but NSS resolve fails (e.g. UID mismatch / missing) -> None.
        let res_unresolvable = authenticate_basic_with_ops(
            "alice",
            "pw",
            &AuthBackend::default(),
            |_, _, _| sys::PamOutcome::Authenticated("alice".into()),
            spy_shadow,
            |_| None,
            record_fallback,
        );
        assert!(res_unresolvable.is_none());
        assert_eq!(shadow_calls.get(), 0);

        // 2. PamOrShadow: PAM Denied -> MUST NOT fall back to shadow.
        let res = authenticate_basic_with_ops(
            "alice",
            "wrong",
            &AuthBackend::default(),
            |_, _, _| sys::PamOutcome::Denied(7),
            spy_shadow,
            spy_resolve,
            record_fallback,
        );
        assert!(res.is_none());
        assert_eq!(shadow_calls.get(), 0);
        assert!(fallback_log.lock().unwrap().is_empty());

        // 2b. AUTH-02: PamOrShadow + PAM LoadFailed -> MUST fail closed, NO shadow fallback!
        let res_lf = authenticate_basic_with_ops(
            "alice",
            "pw",
            &AuthBackend::default(),
            |_, _, _| sys::PamOutcome::LoadFailed,
            spy_shadow,
            spy_resolve,
            record_fallback,
        );
        assert!(res_lf.is_none());
        assert_eq!(shadow_calls.get(), 0);
        assert!(fallback_log.lock().unwrap().is_empty());

        // 3. PamOrShadow: PAM Unavailable (genuine ENOENT) -> logs fallback and uses shadow.
        let res = authenticate_basic_with_ops(
            "alice",
            "pw",
            &AuthBackend::default(),
            spy_pam_unavail,
            spy_shadow,
            spy_resolve,
            record_fallback,
        );
        assert_eq!(
            res,
            Some(("alice".into(), vec!["alice".into(), "lpadmin".into()]))
        );
        assert_eq!(shadow_calls.get(), 1);
        assert_eq!(
            *fallback_log.lock().unwrap(),
            vec![("cups".to_string(), "alice".to_string())]
        );

        let res_bad = authenticate_basic_with_ops(
            "alice",
            "bad",
            &AuthBackend::default(),
            spy_pam_unavail,
            spy_shadow,
            spy_resolve,
            record_fallback,
        );
        assert!(res_bad.is_none());
        assert_eq!(shadow_calls.get(), 2);
        assert_eq!(fallback_log.lock().unwrap().len(), 2);

        // 4. PamOnly: succeeds with canonical user, rejects invalid canonical, never falls back
        //    on Unavailable / LoadFailed / Denied.
        let pam_only = AuthBackend::PamOnly {
            service: "cups-enterprise".into(),
        };
        assert_eq!(
            authenticate_basic_with_ops(
                "alice",
                "pw",
                &pam_only,
                |svc, _, _| {
                    assert_eq!(svc, "cups-enterprise");
                    sys::PamOutcome::Authenticated("alice_mapped".into())
                },
                spy_shadow,
                spy_resolve,
                record_fallback,
            ),
            Some((
                "alice_mapped".into(),
                vec!["alice_mapped".into(), "lpadmin".into()]
            ))
        );
        assert!(authenticate_basic_with_ops(
            "alice",
            "pw",
            &pam_only,
            |_, _, _| sys::PamOutcome::Authenticated("+evil".into()),
            spy_shadow,
            spy_resolve,
            record_fallback,
        )
        .is_none());
        for outcome in [
            sys::PamOutcome::Unavailable,
            sys::PamOutcome::LoadFailed,
            sys::PamOutcome::Denied(7),
        ] {
            assert!(authenticate_basic_with_ops(
                "alice",
                "pw",
                &pam_only,
                |_, _, _| outcome.clone(),
                spy_shadow,
                spy_resolve,
                record_fallback,
            )
            .is_none());
        }
        assert_eq!(shadow_calls.get(), 2);

        // 5. ShadowOnly: bypasses PAM
        let pam_before = pam_calls.get();
        let res_shadow = authenticate_basic_with_ops(
            "bob",
            "pw",
            &AuthBackend::ShadowOnly,
            spy_pam_unavail,
            spy_shadow,
            spy_resolve,
            record_fallback,
        );
        assert_eq!(
            res_shadow,
            Some(("bob".into(), vec!["bob".into(), "lpadmin".into()]))
        );
        assert_eq!(pam_calls.get(), pam_before);

        // 6. Empty / NUL / invalid username inputs rejected before PAM/shadow
        let shadow_before = shadow_calls.get();
        for (u, p) in [
            ("", "pw"),
            ("alice", ""),
            ("alice", "bad\0pw"),
            ("+root", "pw"),
            ("-root", "pw"),
            ("alice\r\n", "pw"),
        ] {
            assert!(authenticate_basic_with_ops(
                u,
                p,
                &AuthBackend::ShadowOnly,
                spy_pam_unavail,
                spy_shadow,
                spy_resolve,
                record_fallback,
            )
            .is_none());
        }
        assert_eq!(pam_calls.get(), pam_before);
        assert_eq!(shadow_calls.get(), shadow_before);

        // 7. Exercise default & custom fallback loggers directly.
        log_shadow_fallback_default("cups\r\n", "alice");
        let default_auth = Authenticator::default();
        default_auth.invoke_shadow_fallback_logger("cups", "alice");
    }

    #[test]
    fn authenticator_and_bearer_token_verifier() {
        let verifier = Arc::new(StaticBearerVerifier {
            expected_token: "valid-jwt-123".into(),
            identity: VerifiedIdentity {
                user: "svc-printer".into(),
                groups: vec!["lpadmin".into()],
            },
        });

        let seen_fb = Arc::new(Mutex::new(Vec::<(String, String)>::new()));
        let seen_fb_clone = Arc::clone(&seen_fb);
        let auth = Authenticator::default()
            .with_token_verifier(verifier)
            .with_shadow_fallback_logger(Arc::new(move |svc, u| {
                seen_fb_clone
                    .lock()
                    .unwrap()
                    .push((svc.to_string(), u.to_string()));
            }));
        assert_eq!(auth.backend(), &AuthBackend::default());
        assert!(format!("{auth:?}").contains("has_token_verifier: true"));
        auth.invoke_shadow_fallback_logger("cups", "alice");
        assert_eq!(
            *seen_fb.lock().unwrap(),
            vec![("cups".to_string(), "alice".to_string())]
        );

        let good_bearer = parse("Bearer valid-jwt-123").unwrap();
        assert_eq!(
            auth.authenticate(&good_bearer),
            Some(("svc-printer".into(), vec!["lpadmin".into()]))
        );

        let bad_bearer = parse("Bearer wrong-token").unwrap();
        assert!(auth.authenticate(&bad_bearer).is_none());

        let empty_bearer = Credentials {
            scheme: "Bearer".into(),
            user: String::new(),
            secret: String::new(),
        };
        assert!(auth.authenticate(&empty_bearer).is_none());

        // Empty user returned by verifier is rejected
        let empty_user_verifier = Arc::new(StaticBearerVerifier {
            expected_token: "tok".into(),
            identity: VerifiedIdentity {
                user: String::new(),
                groups: vec![],
            },
        });
        let auth_empty =
            Authenticator::new(AuthBackend::ShadowOnly).with_token_verifier(empty_user_verifier);
        assert!(auth_empty
            .authenticate(&parse("Bearer tok").unwrap())
            .is_none());

        // Unsupported scheme returns None
        let neg = parse("Negotiate abc").unwrap();
        assert!(auth.authenticate(&neg).is_none());

        // Top-level `authenticate` and `Authenticator::authenticate` on nonexistent local user fail cleanly
        let bad_basic = Credentials {
            scheme: "Basic".into(),
            user: "definitely-not-a-user-xyz".into(),
            secret: "wrong".into(),
        };
        assert!(authenticate(&bad_basic).is_none());
        assert!(auth.authenticate(&bad_basic).is_none());
        assert!(authenticate(&good_bearer).is_none());
    }

    #[test]
    fn auth_scheme_policy_enforces_effective_scheme_and_zeroization() {
        let verifier = Arc::new(StaticBearerVerifier {
            expected_token: "valid-jwt-123".into(),
            identity: VerifiedIdentity {
                user: "svc-printer".into(),
                groups: vec!["lpadmin".into()],
            },
        });
        let auth = Authenticator::new(AuthBackend::ShadowOnly).with_token_verifier(verifier);
        let auth_no_bearer = Authenticator::new(AuthBackend::ShadowOnly);

        let good_bearer = parse("Bearer valid-jwt-123").unwrap();
        let basic_creds = Credentials {
            scheme: "Basic".into(),
            user: "alice".into(),
            secret: "pw".into(),
        };
        let neg_creds = parse("Negotiate YIIF...").unwrap();

        // BearerOnly accepts Bearer and rejects Basic/Negotiate without PAM/shadow.
        assert_eq!(
            auth.authenticate_for(&good_bearer, AuthSchemePolicy::BearerOnly),
            Some(("svc-printer".into(), vec!["lpadmin".into()]))
        );
        assert!(auth
            .authenticate_for(&basic_creds, AuthSchemePolicy::BearerOnly)
            .is_none());
        assert!(auth
            .authenticate_for(&neg_creds, AuthSchemePolicy::BearerOnly)
            .is_none());
        assert!(authenticate_with_policy(
            &good_bearer,
            &AuthBackend::ShadowOnly,
            None,
            AuthSchemePolicy::BearerOnly
        )
        .is_none());

        // BasicOnly rejects even a valid Bearer token!
        assert!(auth
            .authenticate_for(&good_bearer, AuthSchemePolicy::BasicOnly)
            .is_none());
        assert!(authenticate_with_policy(
            &good_bearer,
            &AuthBackend::ShadowOnly,
            None,
            AuthSchemePolicy::BasicOnly
        )
        .is_none());

        // RejectAll rejects every scheme.
        assert!(auth
            .authenticate_for(&good_bearer, AuthSchemePolicy::RejectAll)
            .is_none());
        assert!(auth
            .authenticate_for(&basic_creds, AuthSchemePolicy::RejectAll)
            .is_none());
        assert!(authenticate_with_policy(
            &basic_creds,
            &AuthBackend::ShadowOnly,
            None,
            AuthSchemePolicy::RejectAll
        )
        .is_none());

        // Auto accepts Bearer only when a verifier is attached.
        assert!(auth.has_token_verifier());
        assert!(!auth_no_bearer.has_token_verifier());
        assert!(auth
            .authenticate_for(&good_bearer, AuthSchemePolicy::Auto)
            .is_some());
        assert!(auth_no_bearer
            .authenticate_for(&good_bearer, AuthSchemePolicy::Auto)
            .is_none());
        assert!(authenticate_with_policy(
            &basic_creds,
            &AuthBackend::ShadowOnly,
            None,
            AuthSchemePolicy::Auto
        )
        .is_none());
        let verifier2 = StaticBearerVerifier {
            expected_token: "valid-jwt-123".into(),
            identity: VerifiedIdentity {
                user: "svc-printer".into(),
                groups: vec!["lpadmin".into()],
            },
        };
        assert_eq!(
            authenticate_with_policy(
                &good_bearer,
                &AuthBackend::ShadowOnly,
                Some(&verifier2),
                AuthSchemePolicy::Auto
            ),
            Some(("svc-printer".into(), vec!["lpadmin".into()]))
        );

        // Volatile zeroization via `yindle_sys::zeroize_*` scrubs buffers cleanly (CRYPTO-44).
        let mut raw = Vec::with_capacity(32);
        raw.extend_from_slice(b"top-secret");
        sys::zeroize_vec(&mut raw);
        assert_eq!(raw, [] as [u8; 0]);

        let mut slice = *b"alice:s3cr3t";
        sys::zeroize_bytes(&mut slice);
        assert_eq!(slice, [0u8; 12]);

        let mut secret_str = String::from("hunter2");
        sys::zeroize_string(&mut secret_str);
        assert_eq!(secret_str, "");

        let guard = ZeroizeGuard(b"temp-decoded".to_vec());
        drop(guard);
    }

    #[test]
    fn crypto31_verified_identity_user_and_groups_strictly_validated() {
        let valid_id = VerifiedIdentity {
            user: "alice.smith_1-a".into(),
            groups: vec!["lpadmin".into(), "print-ops_2.0".into()],
        };
        assert!(valid_id.is_valid());
        let ok_verifier = StaticBearerVerifier {
            expected_token: "tok".into(),
            identity: valid_id,
        };
        let bearer = parse("Bearer tok").unwrap();
        assert_eq!(
            authenticate_with(&bearer, &AuthBackend::ShadowOnly, Some(&ok_verifier)),
            Some((
                "alice.smith_1-a".into(),
                vec!["lpadmin".into(), "print-ops_2.0".into()]
            ))
        );

        // Invalid `id.user`: empty, controls, whitespace, leading @/+/-, >256 bytes, reserved tokens.
        let overlong = "a".repeat(sys::MAX_USERNAME_LEN + 1);
        for bad_user in [
            "",
            "@SYSTEM",
            "@OWNER",
            "@group",
            "+root",
            "-root",
            "valid-user",
            "VALID-USER",
            "all",
            "ALL",
            "alice\r\nbob",
            "alice\nbob",
            "alice\0bob",
            "alice\x1fbob",
            "alice\x7fbob",
            "alice\u{0085}bob",
            "alice bob",
            "alice/bob",
            "alice:bob",
            overlong.as_str(),
        ] {
            let bad_id = VerifiedIdentity {
                user: bad_user.into(),
                groups: vec!["lpadmin".into()],
            };
            assert!(
                !bad_id.is_valid(),
                "expected bad VerifiedIdentity user {bad_user:?} to be rejected"
            );
            let verifier = StaticBearerVerifier {
                expected_token: "tok".into(),
                identity: bad_id,
            };
            assert!(
                authenticate_with(&bearer, &AuthBackend::ShadowOnly, Some(&verifier)).is_none(),
                "authenticate_with must reject bad user {bad_user:?}"
            );
        }

        // Invalid `id.groups` entries (even when `id.user` is valid and other groups are valid).
        for bad_group in [
            "",
            "@SYSTEM",
            "@lpadmin",
            "+wheel",
            "-wheel",
            "lp\nadmin",
            "lp\radmin",
            "lp\0admin",
            "lp admin",
            "lp/admin",
            "lp:admin",
            "lp\x1fadmin",
            overlong.as_str(),
        ] {
            let bad_id = VerifiedIdentity {
                user: "alice".into(),
                groups: vec!["lpadmin".into(), bad_group.into()],
            };
            assert!(
                !bad_id.is_valid(),
                "expected bad VerifiedIdentity group {bad_group:?} to be rejected"
            );
            let verifier = StaticBearerVerifier {
                expected_token: "tok".into(),
                identity: bad_id,
            };
            let auth =
                Authenticator::new(AuthBackend::ShadowOnly).with_token_verifier(Arc::new(verifier));
            assert!(
                auth.authenticate(&bearer).is_none(),
                "Authenticator must reject bad group {bad_group:?}"
            );
        }
    }

    #[test]
    fn rhost_helpers_fail_closed_for_unknown_user() {
        assert!(authenticate_basic_with_rhost(
            "definitely-not-a-user-xyz",
            "wrong",
            &AuthBackend::ShadowOnly,
            Some("127.0.0.1")
        )
        .is_none());
        let auth = Authenticator::new(AuthBackend::ShadowOnly);
        let bad_basic = Credentials {
            scheme: "Basic".into(),
            user: "definitely-not-a-user-xyz".into(),
            secret: "wrong".into(),
        };
        assert!(auth
            .authenticate_for_with_rhost(&bad_basic, AuthSchemePolicy::BasicOnly, Some("127.0.0.1"))
            .is_none());
    }
}
