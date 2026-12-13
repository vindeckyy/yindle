//! Connection serving — hardened HTTP/1.1 keep-alive request loop.
//!
//! Port of the `client.c`/`httpState` loop with defense against HTTP request
//! smuggling, Slowloris header/body `DoS`, DNS rebinding, response splitting,
//! and large-body OOM via streaming disk spooling.

use std::fmt::Write as _;
use std::future::Future;
use std::io;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf as TokioReadBuf};
use tokio::time::Instant;

use crate::headers::{is_valid_header_name, is_valid_header_value, zeroize_bytes, zeroize_vec};
use crate::request::{Body, HttpVersion, Method, Request, SpooledBody};
use crate::response::{Response, StatusCode};
use crate::{
    Headers, DEFAULT_MAX_BODY, DEFAULT_SPOOL_THRESHOLD, MAX_HEADER_BLOCK, MAX_TRAILER_BYTES,
    MAX_TRAILER_LINES,
};

/// Default total deadline to receive the complete HTTP header block (30s).
pub const DEFAULT_HEADER_TIMEOUT: Duration = Duration::from_secs(30);
/// Default total deadline to receive a request body (300s).
pub const DEFAULT_BODY_TIMEOUT: Duration = Duration::from_secs(300);
/// Default per-read inactivity deadline while receiving a request body (30s).
///
/// Prevents zero-byte stalled bodies from pinning client slots for the full
/// connection or total body timeout (HTTP-02).
pub const DEFAULT_BODY_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
/// Default deadline to write a response to the peer (30s).
pub const DEFAULT_WRITE_TIMEOUT: Duration = Duration::from_secs(30);
/// Default keep-alive idle timeout between pipelined/persistent requests (30s).
pub const DEFAULT_KEEP_ALIVE_TIMEOUT: Duration = Duration::from_secs(30);

/// RFC 2817 `Upgrade` protocol token for TLS 1.2 (`CRYPTO-45`).
pub const TLS_UPGRADE_1_2: &str = "TLS/1.2";
/// RFC 2817 `Upgrade` protocol token for TLS 1.3 (`CRYPTO-45`).
pub const TLS_UPGRADE_1_3: &str = "TLS/1.3";

/// Choose the advertised RFC 2817 `Upgrade` header token (`"TLS/1.3"` when
/// TLS 1.3 is the minimum configured protocol, otherwise `"TLS/1.2"`; `CRYPTO-45`).
#[must_use]
pub const fn tls_upgrade_token(min_tls_1_3: bool) -> &'static str {
    if min_tls_1_3 {
        TLS_UPGRADE_1_3
    } else {
        TLS_UPGRADE_1_2
    }
}

/// Returns `true` if `tok` matches RFC 2817 `TLS/<digit>.<digit>` (e.g. `TLS/1.2`,
/// `TLS/1.3`; `BUG-50`).
pub(crate) fn is_valid_tls_upgrade_token(tok: &str) -> bool {
    let bytes = tok.as_bytes();
    bytes.len() == 7
        && bytes[..4].eq_ignore_ascii_case(b"TLS/")
        && bytes[4].is_ascii_digit()
        && bytes[5] == b'.'
        && bytes[6].is_ascii_digit()
}

/// Select the default fallback `Upgrade` token when a handler returns `101`
/// without setting an explicit `Upgrade` header (`CRYPTO-45`).
fn negotiate_tls_upgrade_token(headers: &Headers) -> &'static str {
    let mut saw_12 = false;
    let mut saw_13 = false;
    for raw in headers.get_all("upgrade") {
        for tok in raw.split(',').map(str::trim) {
            if tok.eq_ignore_ascii_case(TLS_UPGRADE_1_2) {
                saw_12 = true;
            } else if tok.eq_ignore_ascii_case(TLS_UPGRADE_1_3) {
                saw_13 = true;
            }
        }
    }
    if saw_13 && !saw_12 {
        TLS_UPGRADE_1_3
    } else {
        TLS_UPGRADE_1_2
    }
}

const MAX_CHUNK_LINE_LEN: usize = 64;
const STREAM_CHUNK_SIZE: usize = 16 * 1024;

#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "m68k",
        target_arch = "powerpc",
        target_arch = "powerpc64",
    )
))]
const O_NOFOLLOW: i32 = 0x8000;

#[cfg(all(
    target_os = "linux",
    not(any(
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "m68k",
        target_arch = "powerpc",
        target_arch = "powerpc64",
    ))
))]
const O_NOFOLLOW: i32 = 0x20000;

#[cfg(any(
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly",
))]
const O_NOFOLLOW: i32 = 0x0100;

/// Error class for connection failures.
#[derive(Debug, thiserror::Error)]
pub enum ServeError {
    /// Client disconnected (EOF or reset) — normal termination.
    #[error("peer disconnected")]
    Disconnect,
    /// I/O failure.
    #[error("io: {0}")]
    Io(#[from] io::Error),
    /// Malformed request (a 400/431 was emitted before closing).
    #[error("bad request: {0}")]
    BadRequest(&'static str),
    /// Request body exceeded configured `max_body` (413 was emitted before closing).
    #[error("payload too large")]
    PayloadTooLarge,
    /// Request header block exceeded [`MAX_HEADER_BLOCK`] (431 was emitted before closing).
    #[error("header block too large")]
    HeaderTooLarge,
    /// Header, body, or write deadline expired (408 emitted when appropriate before closing).
    #[error("timeout: {0}")]
    Timeout(&'static str),
}

/// Normal termination outcome of [`serve_connection_with_config`].
#[derive(Debug, PartialEq, Eq)]
pub enum ConnectionOutcome {
    /// Connection closed normally (EOF, `Connection: close`, or `KeepAlive Off`).
    Closed,
    /// Client requested RFC 2817 TLS upgrade and `101 Switching Protocols` was written.
    ///
    /// `leftover` holds any bytes already read ahead from the underlying transport;
    /// wrap the transport in [`PrefixedStream::new(leftover, stream)`] before calling
    /// `TlsAcceptor::accept`.
    UpgradeTls {
        /// Unread bytes that arrived after the `OPTIONS *` upgrade headers.
        leftover: Vec<u8>,
    },
}

/// Stream wrapper that yields preserved read-ahead bytes before reading from `inner`.
///
/// Used after [`ConnectionOutcome::UpgradeTls`] so RFC 2817 TLS handshakes never
/// drop pipelined `ClientHello` bytes that were buffered alongside the HTTP headers.
pub struct PrefixedStream<S> {
    prefix: Vec<u8>,
    pos: usize,
    inner: S,
}

impl<S> PrefixedStream<S> {
    /// Wrap `inner` so `prefix` bytes are read first.
    #[must_use]
    pub const fn new(prefix: Vec<u8>, inner: S) -> Self {
        Self {
            prefix,
            pos: 0,
            inner,
        }
    }

    /// Remaining unconsumed prefix bytes.
    #[must_use]
    pub fn remaining_prefix(&self) -> &[u8] {
        &self.prefix[self.pos..]
    }

    /// Unwrap and return the underlying stream.
    #[must_use]
    pub fn into_inner(self) -> S {
        self.inner
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut TokioReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pos < self.prefix.len() {
            let rem = &self.prefix[self.pos..];
            let n = rem.len().min(buf.remaining());
            buf.put_slice(&rem[..n]);
            self.pos += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Validates HTTP `Host` headers against `ServerName` / `ServerAlias` to defend
/// against DNS rebinding attacks (CVE-2018-4180 / CUPS `cupsdCheckHost`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostValidator {
    /// Configured `ServerName` (e.g. `"print.example.com"`).
    pub server_name: Option<String>,
    /// Configured `ServerAlias` patterns (exact host, `"*"`, or `"*.domain.tld"`).
    pub server_aliases: Vec<String>,
    /// Allow loopback literals (`localhost`, `localhost.localdomain`, `127.0.0.1`, `::1`).
    pub allow_loopback: bool,
}

impl HostValidator {
    /// Construct a validator allowing loopback + `server_name` + `server_aliases`.
    #[must_use]
    pub fn new(server_name: Option<String>, server_aliases: Vec<String>) -> Self {
        Self {
            server_name,
            server_aliases,
            allow_loopback: true,
        }
    }

    /// Returns `true` if `host_header` is syntactically valid and authorized.
    #[must_use]
    pub fn is_allowed(&self, host_header: &str) -> bool {
        let Some(host) = parse_host_header(host_header) else {
            return false;
        };
        if self.allow_loopback && is_loopback_host(&host) {
            return true;
        }
        if let Some(sn) = &self.server_name {
            if host_pattern_matches(sn, &host) {
                return true;
            }
        }
        self.server_aliases
            .iter()
            .any(|alias| host_pattern_matches(alias, &host))
    }
}

/// Standalone `Host` header validator against `ServerName` and `ServerAlias`
/// (always allows loopback hosts `localhost`, `127.0.0.1`, `[::1]`).
#[must_use]
pub fn validate_host(
    host_header: &str,
    server_name: Option<&str>,
    server_aliases: &[String],
) -> bool {
    let validator = HostValidator::new(server_name.map(str::to_string), server_aliases.to_vec());
    validator.is_allowed(host_header)
}

fn parse_host_port(port_str: &str) -> Option<u16> {
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let port = port_str.parse::<u16>().ok()?;
    if port == 0 {
        return None;
    }
    Some(port)
}

/// Parse an HTTP `Host` header value (or URI authority) into its canonical
/// lowercase host and optional non-zero port (`BUG-49`).
///
/// Canonicalizes IPv6 literals via [`std::net::Ipv6Addr::to_string`], rejects
/// port `0`, leading/consecutive dots, empty labels, and disallowed bytes.
fn parse_host_header_with_port(raw: &str) -> Option<(String, Option<u16>)> {
    let s = raw.trim();
    if s.is_empty()
        || s.bytes()
            .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'@' | b'/' | b'\\' | b'?' | b'#'))
    {
        return None;
    }
    if let Some(rest) = s.strip_prefix('[') {
        // IPv6 literal: `[::1]` or `[::1]:631`
        let (addr, after) = rest.split_once(']')?;
        let v6: std::net::Ipv6Addr = addr.parse().ok()?;
        let port = if after.is_empty() {
            None
        } else {
            let port_str = after.strip_prefix(':')?;
            Some(parse_host_port(port_str)?)
        };
        return Some((v6.to_string(), port));
    }
    let (host_part, port) = match s.rsplit_once(':') {
        Some((h, port_str)) => {
            if h.contains(':') {
                return None;
            }
            (h, Some(parse_host_port(port_str)?))
        }
        None => (s, None),
    };
    // Allow at most one trailing FQDN dot (`srv.example.`); reject leading or
    // consecutive dots (`..corp.example`, `a..b`, `srv.example..`).
    let clean = host_part.strip_suffix('.').unwrap_or(host_part);
    if clean.is_empty() {
        return None;
    }
    for label in clean.split('.') {
        if label.is_empty()
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return None;
        }
    }
    Some((clean.to_ascii_lowercase(), port))
}

/// Parse an HTTP `Host` header value into its normalized lowercase host (without port).
fn parse_host_header(raw: &str) -> Option<String> {
    parse_host_header_with_port(raw).map(|(host, _)| host)
}

fn is_loopback_host(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost")
        || host.eq_ignore_ascii_case("localhost.localdomain")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

fn host_pattern_matches(pattern: &str, host: &str) -> bool {
    let raw = pattern.trim();
    if raw.is_empty() {
        return false;
    }
    // Reject `"*."` / `"*.."` before trimming dots so they never degrade to `"*"` (`BUG-49`).
    if raw == "*" {
        return true;
    }
    if let Some(rest) = raw.strip_prefix("*.") {
        let suffix = rest.strip_suffix('.').unwrap_or(rest);
        if suffix.is_empty()
            || suffix.starts_with('.')
            || suffix.ends_with('.')
            || suffix.contains("..")
        {
            return false;
        }
        let suffix_lower = suffix.to_ascii_lowercase();
        let dot_suffix = format!(".{suffix_lower}");
        return host.ends_with(&dot_suffix) && host.len() > dot_suffix.len();
    }
    if raw.contains('*') {
        return false;
    }
    // Canonicalize IPv6 patterns (bare `2001:db8::1` or bracketed `[2001:db8::1]`).
    let unbracketed = raw
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(raw);
    if let Ok(v6) = unbracketed.parse::<std::net::Ipv6Addr>() {
        return host == v6.to_string();
    }
    let pat = raw.strip_suffix('.').unwrap_or(raw);
    if pat.is_empty() || pat.starts_with('.') || pat.ends_with('.') || pat.contains("..") {
        return false;
    }
    host.eq_ignore_ascii_case(pat)
}

/// Legacy options struct controlling [`serve_connection`] (preserved for
/// backward compatibility with existing callers).
#[derive(Debug, Clone)]
pub struct ServerOptions {
    /// `ServerTokens` string (upstream `ServerTokens` directive).
    pub server_tokens: String,
    /// `MaxRequestSize` (0 defaults to [`DEFAULT_MAX_BODY`] = 64 MiB for safety).
    pub max_body: usize,
    /// `Timeout` — idle-connection seconds (upstream `Timeout`/300).
    pub idle_timeout: Duration,
    /// Legacy cap on malformed requests (connections now close on the first framing error).
    pub max_bad_requests: u32,
}

impl Default for ServerOptions {
    fn default() -> Self {
        Self {
            server_tokens: "CUPS/2.5 (yindle)".into(),
            max_body: DEFAULT_MAX_BODY,
            idle_timeout: Duration::from_secs(300),
            max_bad_requests: 1,
        }
    }
}

/// Full hardened server configuration for [`serve_connection_with_config`].
#[derive(Debug, Clone)]
pub struct ServerConfig {
    /// `ServerTokens` header value.
    pub server_tokens: String,
    /// Maximum request body bytes (`None` = unlimited, recommended only with spooling).
    pub max_body: Option<usize>,
    /// Bodies larger than this stream to a `0600` temporary spool file on disk
    /// (`None` keeps all bodies up to `max_body` in RAM).
    pub spool_threshold: Option<usize>,
    /// Directory for spooled body temp files (defaults to `std::env::temp_dir()`).
    pub spool_dir: Option<PathBuf>,
    /// Idle wait timeout before the first request arrives.
    pub idle_timeout: Duration,
    /// `KeepAlive On/Off`.
    pub keep_alive: bool,
    /// `KeepAliveTimeout` between persistent requests on the same connection.
    pub keep_alive_timeout: Duration,
    /// Total deadline to finish receiving a request's header block (defeats Slowloris).
    pub header_timeout: Duration,
    /// Total deadline to finish receiving a request body.
    pub body_timeout: Duration,
    /// Deadline to write and flush an HTTP response.
    pub write_timeout: Duration,
    /// Optional `Host` header allowlist (`ServerName` / `ServerAlias`) against DNS rebinding.
    pub host_validator: Option<HostValidator>,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            server_tokens: "CUPS/2.5 (yindle)".into(),
            max_body: Some(DEFAULT_MAX_BODY),
            spool_threshold: Some(DEFAULT_SPOOL_THRESHOLD),
            spool_dir: None,
            idle_timeout: Duration::from_secs(300),
            keep_alive: true,
            keep_alive_timeout: DEFAULT_KEEP_ALIVE_TIMEOUT,
            header_timeout: DEFAULT_HEADER_TIMEOUT,
            body_timeout: DEFAULT_BODY_TIMEOUT,
            write_timeout: DEFAULT_WRITE_TIMEOUT,
            host_validator: None,
        }
    }
}

impl From<&ServerOptions> for ServerConfig {
    fn from(opts: &ServerOptions) -> Self {
        let effective_max = if opts.max_body == 0 {
            DEFAULT_MAX_BODY
        } else {
            opts.max_body
        };
        Self {
            server_tokens: opts.server_tokens.clone(),
            max_body: Some(effective_max),
            // Legacy `serve_connection` callers read `req.body.as_bytes()`,
            // so keep bodies in RAM up to `effective_max` unless ServerConfig is used.
            spool_threshold: None,
            spool_dir: None,
            idle_timeout: opts.idle_timeout,
            keep_alive: true,
            keep_alive_timeout: opts.idle_timeout.min(DEFAULT_KEEP_ALIVE_TIMEOUT),
            header_timeout: DEFAULT_HEADER_TIMEOUT
                .min(opts.idle_timeout.max(Duration::from_secs(1))),
            body_timeout: DEFAULT_BODY_TIMEOUT,
            write_timeout: DEFAULT_WRITE_TIMEOUT,
            host_validator: None,
        }
    }
}

/// Per-request body limits returned by a headers-first precheck hook
/// ([`serve_connection_with_precheck`]).
///
/// Any `Some(..)` `max_body` or `body_timeout` can only tighten (never exceed)
/// the connection's [`ServerConfig`] limits. `body_idle_timeout` overrides
/// [`DEFAULT_BODY_IDLE_TIMEOUT`] (clamped to the effective `body_timeout`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BodyPolicy {
    /// Optional tighter per-request body byte cap (e.g. smaller unauthenticated cap).
    pub max_body: Option<usize>,
    /// Optional tighter total deadline to finish receiving the request body.
    pub body_timeout: Option<Duration>,
    /// Optional per-read inactivity timeout while receiving the request body
    /// (`None` uses [`DEFAULT_BODY_IDLE_TIMEOUT`]).
    pub body_idle_timeout: Option<Duration>,
}

impl BodyPolicy {
    /// Inherit [`ServerConfig`] body limits and [`DEFAULT_BODY_IDLE_TIMEOUT`].
    #[must_use]
    pub const fn inherit() -> Self {
        Self {
            max_body: None,
            body_timeout: None,
            body_idle_timeout: None,
        }
    }
}

/// Decision returned by a headers-first pre-body authorization hook
/// ([`serve_connection_with_precheck`]).
#[derive(Debug)]
pub enum PrecheckDecision<T = ()> {
    /// Proceed to read/spool the request body using `policy` and pass `(req, state)`
    /// to the main request handler.
    Continue {
        /// Parsed request (headers only; `body` is still [`Body::Empty`]).
        req: Request,
        /// Caller-defined state forwarded to the post-body handler (e.g. auth identity).
        state: T,
        /// Per-request body size and timeout policy.
        policy: BodyPolicy,
    },
    /// Reject or answer the request immediately without reading or spooling the body
    /// (e.g. `401`, `403`, `426`, `429`, or `101 Switching Protocols`).
    ///
    /// If the request declared a pending body (`Content-Length > 0`,
    /// `Transfer-Encoding: chunked`, or HTTP/1.0 close-delimited), `httpd`
    /// forces `Connection: close` and closes the connection cleanly so unread
    /// body bytes cannot desynchronize a persistent connection.
    Respond(Response),
}

impl PrecheckDecision<()> {
    /// Continue reading the body with default [`ServerConfig`] limits and `()` state.
    #[must_use]
    pub const fn continue_default(req: Request) -> Self {
        Self::Continue {
            req,
            state: (),
            policy: BodyPolicy::inherit(),
        }
    }
}

impl<T> PrecheckDecision<T> {
    /// Continue reading the body with caller state `state` and `policy`.
    #[must_use]
    pub const fn allow(req: Request, state: T, policy: BodyPolicy) -> Self {
        Self::Continue { req, state, policy }
    }

    /// Answer immediately without reading or spooling the request body.
    #[must_use]
    pub const fn respond(resp: Response) -> Self {
        Self::Respond(resp)
    }
}

/// Cursor-backed read buffer eliminating O(N²) `Vec::remove(0)` front-shifts,
/// keeping async future frames small, and zeroizing consumed/dropped request
/// bytes so HTTP `Authorization` credentials do not linger in heap memory.
struct ReadBuf {
    data: Vec<u8>,
    pos: usize,
    scratch: Vec<u8>,
}

impl ReadBuf {
    fn with_capacity(cap: usize) -> Self {
        Self {
            data: Vec::with_capacity(cap),
            pos: 0,
            scratch: vec![0u8; STREAM_CHUNK_SIZE],
        }
    }

    fn from_vec(data: Vec<u8>) -> Self {
        Self {
            data,
            pos: 0,
            scratch: vec![0u8; STREAM_CHUNK_SIZE],
        }
    }

    fn as_slice(&self) -> &[u8] {
        &self.data[self.pos..]
    }

    fn len(&self) -> usize {
        self.data.len() - self.pos
    }

    fn is_empty(&self) -> bool {
        self.pos >= self.data.len()
    }

    fn extend_from_scratch(&mut self, n: usize) {
        self.compact_if_needed();
        if self.data.len().saturating_add(n) > self.data.capacity() {
            // Reallocate explicitly and zeroize the old allocation before freeing.
            let unread = self.data.len() - self.pos;
            let new_cap = unread
                .saturating_add(n)
                .next_power_of_two()
                .max(STREAM_CHUNK_SIZE);
            let mut next = Vec::with_capacity(new_cap);
            next.extend_from_slice(&self.data[self.pos..]);
            zeroize_vec(&mut self.data);
            self.data = next;
            self.pos = 0;
        }
        self.data.extend_from_slice(&self.scratch[..n]);
        zeroize_bytes(&mut self.scratch[..n]);
    }

    fn consume(&mut self, n: usize) {
        let new_pos = (self.pos + n).min(self.data.len());
        zeroize_bytes(&mut self.data[self.pos..new_pos]);
        self.pos = new_pos;
        if self.pos == self.data.len() {
            self.data.clear();
            self.pos = 0;
        } else if self.pos >= 4096 {
            self.compact();
        }
    }

    fn compact(&mut self) {
        if self.pos == 0 {
            return;
        }
        let old_len = self.data.len();
        let rem = old_len - self.pos;
        self.data.copy_within(self.pos..old_len, 0);
        zeroize_bytes(&mut self.data[rem..old_len]);
        self.data.truncate(rem);
        self.pos = 0;
    }

    fn compact_if_needed(&mut self) {
        if self.pos > 0 && self.pos >= self.data.len() / 2 {
            self.compact();
        }
    }

    fn into_remaining(mut self) -> Vec<u8> {
        self.compact();
        std::mem::take(&mut self.data)
    }
}

impl Drop for ReadBuf {
    fn drop(&mut self) {
        zeroize_vec(&mut self.data);
        zeroize_vec(&mut self.scratch);
    }
}

/// Serve one connection until close using legacy [`ServerOptions`].
///
/// Backward-compatible wrapper around [`serve_connection_with_config`]: on RFC 2817
/// `101 Switching Protocols`, returns `Err(ServeError::Disconnect)`. New callers
/// needing read-ahead buffer handoff, disk spooling, or headers-first pre-body
/// authorization should call [`serve_connection_with_config`] or
/// [`serve_connection_with_precheck`].
pub async fn serve_connection<S>(
    stream: &mut S,
    opts: &ServerOptions,
    handler: impl FnMut(Request) -> Response + Send,
) -> Result<(), ServeError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let cfg = ServerConfig::from(opts);
    match serve_connection_with_config(stream, &cfg, handler).await? {
        ConnectionOutcome::Closed => Ok(()),
        ConnectionOutcome::UpgradeTls { .. } => Err(ServeError::Disconnect),
    }
}

/// Serve one connection with full [`ServerConfig`] hardening (timeouts,
/// anti-smuggling, `KeepAlive`, `Host` validation, disk spooling, and
/// RFC 2817 leftover buffer handoff).
pub async fn serve_connection_with_config<S>(
    stream: &mut S,
    cfg: &ServerConfig,
    mut handler: impl FnMut(Request) -> Response + Send,
) -> Result<ConnectionOutcome, ServeError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    serve_connection_with_precheck(
        stream,
        cfg,
        |req| std::future::ready(PrecheckDecision::continue_default(req)),
        |req, ()| std::future::ready(handler(req)),
    )
    .await
}

/// Serve one connection with a headers-first pre-body authorization hook (HTTP-01).
///
/// For each request on the connection:
/// 1. Reads and parses the request line and headers (zeroizing header bytes in
///    the connection read buffer immediately after parsing).
/// 2. Enforces HTTP version (`505`), `Host` validation (`400`), and anti-smuggling
///    body framing rules (`400`).
/// 3. Invokes `precheck(req).await` **before** emitting `100 Continue`, reading,
///    or spooling any body bytes.
///    - On [`PrecheckDecision::Respond`], writes the response directly; if the
///      request declared a pending body, forces `Connection: close` and closes
///      the connection cleanly.
///    - On [`PrecheckDecision::Continue`], reads/spools the body enforcing
///      `policy` (clamped to `cfg` limits) and [`DEFAULT_BODY_IDLE_TIMEOUT`],
///      then invokes `handler(req, state).await`.
/// 4. Triggers [`ConnectionOutcome::UpgradeTls`] on `101 Switching Protocols`
///    **only** when `req.wants_tls_upgrade` is `true` and no unread body is pending.
pub async fn serve_connection_with_precheck<S, T, P, PFut, H, HFut>(
    stream: &mut S,
    cfg: &ServerConfig,
    mut precheck: P,
    mut handler: H,
) -> Result<ConnectionOutcome, ServeError>
where
    S: AsyncRead + AsyncWrite + Unpin,
    P: FnMut(Request) -> PFut,
    PFut: Future<Output = PrecheckDecision<T>>,
    H: FnMut(Request, T) -> HFut,
    HFut: Future<Output = Response>,
{
    let mut buf = ReadBuf::with_capacity(16 * 1024);
    let mut req_count = 0u64;

    loop {
        let wait_timeout = if req_count == 0 {
            cfg.idle_timeout
        } else {
            cfg.keep_alive_timeout
        };
        let req = match read_request(stream, &mut buf, wait_timeout, cfg.header_timeout).await {
            Ok(Some(req)) => req,
            Ok(None) => return Ok(ConnectionOutcome::Closed),
            Err(e) => return write_read_error(stream, cfg.write_timeout, e).await,
        };
        req_count += 1;

        if req.version == HttpVersion::Other {
            let resp = Response::status(StatusCode::VERSION_NOT_SUPPORTED);
            let _ = write_response(stream, &resp, false, false, cfg.write_timeout).await;
            return Ok(ConnectionOutcome::Closed);
        }

        // Strict Host enforcement on HTTP/1.1 + optional DNS-rebinding check.
        if let Err(e) = validate_request_host(&req, cfg.host_validator.as_ref()) {
            let resp = Response::status(StatusCode::BAD_REQUEST);
            let _ = write_response(stream, &resp, false, false, cfg.write_timeout).await;
            return Err(e);
        }

        // Strict anti-smuggling framing check BEFORE precheck or body read.
        let framing = match validate_body_framing(&req) {
            Ok(f) => f,
            Err(e) => {
                let resp = Response::status(StatusCode::BAD_REQUEST);
                let _ = write_response(stream, &resp, false, false, cfg.write_timeout).await;
                return Err(e);
            }
        };

        // RFC 9110 §10.1.1 (`BUG-48`): validate ALL `Expect` headers before precheck,
        // returning `417 Expectation Failed` on any unknown/malformed expectation token.
        if validate_expect_headers(&req).is_err() {
            let resp = Response::status(StatusCode::EXPECTATION_FAILED);
            let _ = write_response(stream, &resp, false, false, cfg.write_timeout).await;
            return Ok(ConnectionOutcome::Closed);
        }

        let head_only = req.method == Method::Head;
        let client_keep = req.keep_alive && cfg.keep_alive;
        let wants_tls_upgrade = req.wants_tls_upgrade;
        let default_upgrade_token = negotiate_tls_upgrade_token(&req.headers);
        let has_pending_body =
            !matches!(framing, BodyFraming::None | BodyFraming::ContentLength(0));

        // RFC 2817 / `BUG-50`: reject `OPTIONS *` TLS upgrade carrying a request body
        // with `400 Bad Request` rather than allowing `101 Switching Protocols`.
        if wants_tls_upgrade && has_pending_body {
            let resp = Response::status(StatusCode::BAD_REQUEST);
            let _ = write_response(stream, &resp, false, false, cfg.write_timeout).await;
            return Err(ServeError::BadRequest(
                "OPTIONS * TLS upgrade must not carry a request body",
            ));
        }

        // Headers-first pre-body check (HTTP-01): may reject 401/403/426/429 or
        // answer 101 BEFORE emitting `100 Continue` or reading/spooling the body.
        let (mut req, state, policy) = match precheck(req).await {
            PrecheckDecision::Continue { req, state, policy } => (req, state, policy),
            PrecheckDecision::Respond(resp) => {
                let flags = ResponseFlags {
                    head_only,
                    keep_alive: client_keep && !has_pending_body,
                    allow_tls_upgrade: wants_tls_upgrade && !has_pending_body,
                    default_upgrade_token,
                };
                if let Some(outcome) = finish_response(stream, &mut buf, cfg, resp, flags).await? {
                    return Ok(outcome);
                }
                continue;
            }
        };

        // Read/spool the request body under `policy` + inactivity timeout (closes on error).
        if let Err(e) =
            read_body_with_framing(stream, &mut buf, &mut req, cfg, framing, &policy).await
        {
            return write_body_error(stream, cfg.write_timeout, e).await;
        }

        let resp = handler(req, state).await;
        let flags = ResponseFlags {
            head_only,
            keep_alive: client_keep,
            allow_tls_upgrade: wants_tls_upgrade,
            default_upgrade_token,
        };
        if let Some(outcome) = finish_response(stream, &mut buf, cfg, resp, flags).await? {
            return Ok(outcome);
        }
    }
}

async fn write_read_error<S: AsyncWrite + Unpin>(
    stream: &mut S,
    write_timeout: Duration,
    err: ServeError,
) -> Result<ConnectionOutcome, ServeError> {
    let status = match err {
        ServeError::Disconnect | ServeError::Io(_) => return Err(err),
        ServeError::HeaderTooLarge => StatusCode::HEADER_FIELDS_TOO_LARGE,
        ServeError::Timeout(_) => StatusCode::REQUEST_TIMEOUT,
        _ => StatusCode::BAD_REQUEST,
    };
    let resp = Response::status(status);
    let _ = write_response(stream, &resp, false, false, write_timeout).await;
    Err(err)
}

async fn write_body_error<S: AsyncWrite + Unpin>(
    stream: &mut S,
    write_timeout: Duration,
    err: ServeError,
) -> Result<ConnectionOutcome, ServeError> {
    let status = match err {
        ServeError::Disconnect | ServeError::Io(_) => return Err(err),
        ServeError::PayloadTooLarge => StatusCode::TOO_LARGE,
        ServeError::Timeout(_) => StatusCode::REQUEST_TIMEOUT,
        _ => StatusCode::BAD_REQUEST,
    };
    let resp = Response::status(status);
    let _ = write_response(stream, &resp, false, false, write_timeout).await;
    Err(err)
}

#[derive(Clone, Copy)]
struct ResponseFlags {
    head_only: bool,
    keep_alive: bool,
    allow_tls_upgrade: bool,
    default_upgrade_token: &'static str,
}

async fn finish_response<S: AsyncWrite + Unpin>(
    stream: &mut S,
    buf: &mut ReadBuf,
    cfg: &ServerConfig,
    mut resp: Response,
    flags: ResponseFlags,
) -> Result<Option<ConnectionOutcome>, ServeError> {
    resp.headers.set("Server", cfg.server_tokens.clone());

    // HTTP-07: Only trigger RFC 2817 TLS upgrade handoff when the request
    // genuinely requested `OPTIONS *` + `Connection: Upgrade` + `Upgrade: TLS/<d>.<d>`.
    if resp.status == StatusCode::SWITCHING_PROTOCOLS && flags.allow_tls_upgrade {
        if !resp.headers.connection_has("upgrade") {
            resp.headers.set("Connection", "Upgrade");
        }
        if !resp.headers.contains("upgrade") {
            resp.headers.set("Upgrade", flags.default_upgrade_token);
        }
        write_response(stream, &resp, false, true, cfg.write_timeout).await?;
        let leftover = std::mem::replace(buf, ReadBuf::with_capacity(0)).into_remaining();
        return Ok(Some(ConnectionOutcome::UpgradeTls { leftover }));
    }

    let keep = flags.keep_alive
        && !resp.headers.connection_has("close")
        && resp.status != StatusCode::SWITCHING_PROTOCOLS;
    if !keep && resp.headers.contains("connection") && !resp.headers.connection_has("close") {
        let existing = resp.headers.get("connection").unwrap_or("").to_string();
        resp.headers.set("Connection", format!("{existing}, close"));
    }
    write_response(stream, &resp, flags.head_only, keep, cfg.write_timeout).await?;
    if !keep {
        return Ok(Some(ConnectionOutcome::Closed));
    }
    Ok(None)
}

/// Extract `(scheme, authority)` from an absolute-form HTTP request-target
/// (RFC 9112 §3.2.2, `BUG-49`).
fn parse_absolute_uri_authority(uri: &str) -> Result<Option<(&str, &str)>, ServeError> {
    let Some((scheme, rest)) = uri.split_once("://") else {
        return Ok(None);
    };
    if scheme.is_empty()
        || !scheme.as_bytes()[0].is_ascii_alphabetic()
        || !scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    {
        return Ok(None);
    }
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..end];
    if authority.is_empty() || authority.contains('@') {
        return Err(ServeError::BadRequest("invalid absolute-URI authority"));
    }
    Ok(Some((scheme, authority)))
}

fn default_port_for_scheme(scheme: &str) -> Option<u16> {
    if scheme.eq_ignore_ascii_case("http") {
        Some(80)
    } else if scheme.eq_ignore_ascii_case("https") {
        Some(443)
    } else if scheme.eq_ignore_ascii_case("ipp") || scheme.eq_ignore_ascii_case("ipps") {
        Some(631)
    } else {
        None
    }
}

fn validate_request_host(
    req: &Request,
    validator: Option<&HostValidator>,
) -> Result<(), ServeError> {
    let host_count = req.headers.count("host");
    if host_count > 1 {
        return Err(ServeError::BadRequest("duplicate Host header"));
    }
    // RFC 9112 §3.2 & `BUG-04`: HTTP/1.1 always requires `Host`, and when
    // `HostValidator` (DNS-rebinding defense) is enabled, HTTP/1.0 and HTTP/0.9
    // requests without `Host` must also be rejected with `400 Bad Request`.
    if (req.version == HttpVersion::V11 || validator.is_some()) && host_count == 0 {
        return Err(ServeError::BadRequest("missing Host header"));
    }
    let mut parsed_host: Option<(String, Option<u16>)> = None;
    if let Some(host_val) = req.headers.get("host") {
        let Some(hp) = parse_host_header_with_port(host_val) else {
            return Err(ServeError::BadRequest("malformed Host header"));
        };
        if let Some(v) = validator {
            if !v.is_allowed(host_val) {
                return Err(ServeError::BadRequest("disallowed Host header"));
            }
        }
        parsed_host = Some(hp);
    }
    // RFC 9112 §3.2.2 (`BUG-49`): if request-target is in absolute-form, its
    // authority must be syntactically valid and match the `Host` header.
    if let Some((scheme, authority)) = parse_absolute_uri_authority(&req.uri)? {
        let Some((auth_host, auth_port)) = parse_host_header_with_port(authority) else {
            return Err(ServeError::BadRequest("malformed absolute-URI authority"));
        };
        if let Some((ref hdr_host, hdr_port)) = parsed_host {
            let def_port = default_port_for_scheme(scheme);
            let ports_match = auth_port == hdr_port
                || (auth_port.or(def_port).is_some()
                    && auth_port.or(def_port) == hdr_port.or(def_port));
            if auth_host != *hdr_host || !ports_match {
                return Err(ServeError::BadRequest(
                    "absolute-URI authority does not match Host header",
                ));
            }
        } else if let Some(v) = validator {
            if !v.is_allowed(authority) {
                return Err(ServeError::BadRequest("disallowed absolute-URI authority"));
            }
        }
    }
    Ok(())
}

/// Validate all `Expect` headers per RFC 9110 §10.1.1 (`BUG-48`).
///
/// Returns `Ok(true)` if `100-continue` was requested and no unknown tokens
/// exist, `Ok(false)` if no `Expect` headers were sent, or `Err(())` for any
/// unknown/empty expectation token (caller responds `417 Expectation Failed`).
fn validate_expect_headers(req: &Request) -> Result<bool, ()> {
    let mut wants_continue = false;
    for raw in req.headers.get_all("expect") {
        let mut saw_token = false;
        for part in raw.split(',') {
            let tok = part.trim();
            if tok.is_empty() {
                return Err(());
            }
            if tok.eq_ignore_ascii_case("100-continue") {
                wants_continue = true;
                saw_token = true;
            } else {
                return Err(());
            }
        }
        if !saw_token {
            return Err(());
        }
    }
    Ok(wants_continue)
}

/// Read one request line + headers enforcing strict `\r\n\r\n` framing and
/// total `header_timeout` (Slowloris defense).
async fn read_request<R: AsyncRead + Unpin>(
    r: &mut R,
    buf: &mut ReadBuf,
    idle_timeout: Duration,
    header_timeout: Duration,
) -> Result<Option<Request>, ServeError> {
    // Wait for the very first byte using idle_timeout; clean EOF returns Ok(None).
    if buf.is_empty() {
        match tokio::time::timeout(idle_timeout, r.read(&mut buf.scratch)).await {
            Ok(Ok(0)) => return Ok(None),
            Ok(Ok(n)) => buf.extend_from_scratch(n),
            Ok(Err(e)) if e.kind() == io::ErrorKind::UnexpectedEof => {
                return Err(ServeError::Disconnect);
            }
            Ok(Err(e)) => return Err(ServeError::Io(e)),
            Err(_) => return Err(ServeError::Disconnect),
        }
    }

    // Once any byte of a request exists, enforce a hard overall header deadline.
    let deadline = Instant::now() + header_timeout;
    let header_end = loop {
        if let Some(pos) = find_header_end(buf.as_slice()) {
            if pos > MAX_HEADER_BLOCK {
                return Err(ServeError::HeaderTooLarge);
            }
            break pos;
        }
        if buf.len() > MAX_HEADER_BLOCK + 3 {
            return Err(ServeError::HeaderTooLarge);
        }
        match tokio::time::timeout_at(deadline, r.read(&mut buf.scratch)).await {
            Ok(Ok(0)) => return Err(ServeError::Disconnect),
            Ok(Ok(n)) => buf.extend_from_scratch(n),
            Ok(Err(e)) if e.kind() == io::ErrorKind::UnexpectedEof => {
                return Err(ServeError::Disconnect);
            }
            Ok(Err(e)) => return Err(ServeError::Io(e)),
            Err(_) => return Err(ServeError::Timeout("header read deadline exceeded")),
        }
    };

    // Parse directly from the read buffer without allocating an extra `head: String`,
    // then immediately zeroize the header bytes in `ReadBuf` via `consume` (AUTH-03/CS-04).
    let parsed = match std::str::from_utf8(&buf.as_slice()[..header_end]) {
        Ok(head) => parse_request_head(head),
        Err(_) => Err(ServeError::BadRequest("non-UTF-8 header block")),
    };
    buf.consume(header_end + 4); // strict \r\n\r\n (zeroizes consumed header bytes)

    parsed.map(Some)
}

fn parse_request_head(head: &str) -> Result<Request, ServeError> {
    let mut lines = head.split("\r\n");
    let reqline = lines
        .next()
        .ok_or(ServeError::BadRequest("empty request line"))?;
    if reqline.contains('\r') || reqline.contains('\n') {
        return Err(ServeError::BadRequest("bare CR/LF in request line"));
    }

    let parts: Vec<&str> = reqline.split(' ').collect();
    let (method_tok, uri, version) = match parts.as_slice() {
        [m, u, v] => {
            let ver = match *v {
                "HTTP/1.0" => HttpVersion::V10,
                "HTTP/1.1" => HttpVersion::V11,
                other => {
                    if is_http_version_syntax(other) {
                        HttpVersion::Other
                    } else {
                        return Err(ServeError::BadRequest("malformed HTTP version"));
                    }
                }
            };
            (*m, *u, ver)
        }
        [m, u] if *m == "GET" => (*m, *u, HttpVersion::V09),
        [_, _] => return Err(ServeError::BadRequest("HTTP/0.9 only permits GET")),
        _ => return Err(ServeError::BadRequest("malformed request line")),
    };

    if !is_valid_header_name(method_tok)
        || uri.is_empty()
        || uri.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return Err(ServeError::BadRequest("invalid method or URI"));
    }

    let method = Method::parse(method_tok);
    let mut headers = Headers::new();
    for line in lines {
        if line.is_empty() {
            return Err(ServeError::BadRequest("unexpected empty line in headers"));
        }
        if line.contains('\r') || line.contains('\n') {
            return Err(ServeError::BadRequest("bare CR/LF in header line"));
        }
        // Reject obs-fold continuation lines (RFC 9112 §5.2).
        if line.starts_with([' ', '\t']) {
            return Err(ServeError::BadRequest(
                "obs-fold header continuation rejected",
            ));
        }
        let Some((name, raw_val)) = line.split_once(':') else {
            return Err(ServeError::BadRequest("malformed header line"));
        };
        // Reject whitespace before `:` and any non-token header name (smuggling defense).
        if !is_valid_header_name(name) {
            return Err(ServeError::BadRequest("invalid header name"));
        }
        let val = raw_val.trim_matches([' ', '\t']);
        if !is_valid_header_value(val) {
            return Err(ServeError::BadRequest("invalid header value"));
        }
        headers.push(name, val);
    }

    if version == HttpVersion::V09 && headers.iter().next().is_some() {
        return Err(ServeError::BadRequest("headers not allowed on HTTP/0.9"));
    }

    if headers.count("authorization") > 1 {
        return Err(ServeError::BadRequest("duplicate Authorization header"));
    }

    let keep_alive = match version {
        HttpVersion::V11 => !headers.connection_has("close"),
        HttpVersion::V10 => {
            headers.connection_has("keep-alive") && !headers.connection_has("close")
        }
        _ => false,
    };

    let wants_tls_upgrade = version == HttpVersion::V11
        && method == Method::Options
        && uri == "*"
        && headers.connection_has("upgrade")
        && headers.get_all("upgrade").any(|v| {
            v.split(',')
                .any(|tok| is_valid_tls_upgrade_token(tok.trim()))
        });

    Ok(Request {
        method,
        method_token: method_tok.to_string(),
        uri: uri.to_string(),
        version,
        headers,
        body: Body::Empty,
        keep_alive,
        wants_tls_upgrade,
    })
}

fn is_http_version_syntax(v: &str) -> bool {
    let Some(rest) = v.strip_prefix("HTTP/") else {
        return false;
    };
    let bytes = rest.as_bytes();
    bytes.len() == 3 && bytes[0].is_ascii_digit() && bytes[1] == b'.' && bytes[2].is_ascii_digit()
}

/// Strictly locate `\r\n\r\n` (rejects bare `\n\n` to prevent request smuggling).
fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BodyFraming {
    None,
    ContentLength(usize),
    Chunked,
    UntilEof,
}

/// Validate `Transfer-Encoding` and `Content-Length` strictly per RFC 9112 §6.3.
fn validate_body_framing(req: &Request) -> Result<BodyFraming, ServeError> {
    let te_count = req.headers.count("transfer-encoding");
    let cl_count = req.headers.count("content-length");

    // Smuggling defense: NEVER allow both Transfer-Encoding and Content-Length.
    if te_count > 0 && cl_count > 0 {
        return Err(ServeError::BadRequest(
            "conflicting Transfer-Encoding and Content-Length",
        ));
    }

    if te_count > 0 {
        // RFC 9112 §6.1 & `BUG-05`: Transfer-Encoding is only defined for HTTP/1.1.
        if req.version != HttpVersion::V11 {
            return Err(ServeError::BadRequest(
                "Transfer-Encoding is not allowed on non-HTTP/1.1 requests",
            ));
        }
        let mut codings = Vec::new();
        for raw in req.headers.get_all("transfer-encoding") {
            for part in raw.split(',') {
                let t = part.trim();
                // HTTP-05: reject empty Transfer-Encoding elements (e.g. `,chunked`)
                // to eliminate front-end/backend framing differentials.
                if t.is_empty() {
                    return Err(ServeError::BadRequest("empty element in Transfer-Encoding"));
                }
                codings.push(t);
            }
        }
        // Only accept a single clean `chunked` transfer coding.
        if codings.len() == 1 && codings[0].eq_ignore_ascii_case("chunked") {
            return Ok(BodyFraming::Chunked);
        }
        return Err(ServeError::BadRequest("unsupported Transfer-Encoding"));
    }

    if cl_count > 1 {
        return Err(ServeError::BadRequest("duplicate Content-Length"));
    }

    if let Some(raw_cl) = req.headers.get("content-length") {
        if raw_cl.is_empty() || !raw_cl.bytes().all(|b| b.is_ascii_digit()) {
            return Err(ServeError::BadRequest("malformed Content-Length"));
        }
        let len = raw_cl
            .parse::<usize>()
            .map_err(|_| ServeError::BadRequest("Content-Length overflow"))?;
        return Ok(BodyFraming::ContentLength(len));
    }

    // HTTP-03: RFC 9112 §6.3 gives an HTTP/1.1 request with neither Content-Length
    // nor Transfer-Encoding a zero-length body. Close-delimited bodies are gated
    // strictly to legacy HTTP/1.0 requests.
    if req.version == HttpVersion::V10
        && matches!(req.method, Method::Post | Method::Put)
        && req.headers.get("content-type").is_some()
        && !req.keep_alive
    {
        return Ok(BodyFraming::UntilEof);
    }

    Ok(BodyFraming::None)
}

/// Public backward-compatible helper to read and frame a request body.
///
/// Enforces anti-smuggling rules, strict `413` (`ServeError::PayloadTooLarge`)
/// when `max_body` is exceeded (`0` defaults to [`DEFAULT_MAX_BODY`]), and
/// [`DEFAULT_BODY_TIMEOUT`] / [`DEFAULT_BODY_IDLE_TIMEOUT`].
pub async fn read_body<S: AsyncRead + AsyncWrite + Unpin>(
    s: &mut S,
    buf: &mut Vec<u8>,
    req: &mut Request,
    max_body: usize,
) -> Result<(), ServeError> {
    let mut rbuf = ReadBuf::from_vec(std::mem::take(buf));
    let cfg = ServerConfig {
        max_body: Some(if max_body == 0 {
            DEFAULT_MAX_BODY
        } else {
            max_body
        }),
        spool_threshold: None,
        ..ServerConfig::default()
    };
    let framing = validate_body_framing(req)?;
    let body_res =
        read_body_with_framing(s, &mut rbuf, req, &cfg, framing, &BodyPolicy::inherit()).await;
    *buf = rbuf.into_remaining();
    body_res
}

async fn read_body_with_framing<S: AsyncRead + AsyncWrite + Unpin>(
    s: &mut S,
    buf: &mut ReadBuf,
    req: &mut Request,
    cfg: &ServerConfig,
    framing: BodyFraming,
    policy: &BodyPolicy,
) -> Result<(), ServeError> {
    if framing == BodyFraming::None {
        return Ok(());
    }

    let limit = match (cfg.max_body, policy.max_body) {
        (Some(a), Some(b)) => a.min(b),
        (Some(a), None) | (None, Some(a)) => a,
        (None, None) => usize::MAX,
    };

    // Reject oversized Content-Length BEFORE emitting `100 Continue` (RFC 9110 §10.1.1).
    if let BodyFraming::ContentLength(len) = framing {
        if len > limit {
            return Err(ServeError::PayloadTooLarge);
        }
    }

    // RFC 9110 §10.1.1 (`BUG-48`): send `100 Continue` only for HTTP/1.1 requests
    // carrying a `100-continue` expectation across any `Expect` header.
    if req.version == HttpVersion::V11
        && req.headers.get_all("expect").any(|v| {
            v.split(',')
                .any(|t| t.trim().eq_ignore_ascii_case("100-continue"))
        })
    {
        write_all_timeout(s, b"HTTP/1.1 100 Continue\r\n\r\n", cfg.write_timeout).await?;
    }

    let total_timeout = policy
        .body_timeout
        .map_or(cfg.body_timeout, |t| t.min(cfg.body_timeout));
    let idle_timeout = policy
        .body_idle_timeout
        .unwrap_or(DEFAULT_BODY_IDLE_TIMEOUT)
        .min(total_timeout);
    let deadline = Instant::now() + total_timeout;
    let mut sink = BodySink::new(cfg.spool_threshold, cfg.spool_dir.clone());

    let sink_res = match framing {
        BodyFraming::None => unreachable!(),
        BodyFraming::ContentLength(len) => {
            read_exact_to_sink(s, buf, len, deadline, idle_timeout, &mut sink).await
        }
        BodyFraming::Chunked => {
            read_chunked_to_sink(s, buf, limit, deadline, idle_timeout, &mut sink).await
        }
        BodyFraming::UntilEof => {
            read_to_eof_to_sink(s, buf, limit, deadline, idle_timeout, &mut sink).await
        }
    };

    if let Err(err) = sink_res {
        sink.cleanup();
        return Err(err);
    }

    let body = sink.finish(framing == BodyFraming::UntilEof).await?;
    req.body = body;
    Ok(())
}

/// Adaptive body sink: buffers in RAM up to `spool_threshold`, then transparently
/// spills to a `0600` `O_NOFOLLOW` temp file so large print jobs never OOM RAM.
struct BodySink {
    threshold: Option<usize>,
    spool_dir: Option<PathBuf>,
    mem: Vec<u8>,
    file: Option<(PathBuf, tokio::fs::File)>,
    total: u64,
}

impl BodySink {
    fn new(threshold: Option<usize>, spool_dir: Option<PathBuf>) -> Self {
        Self {
            threshold,
            spool_dir,
            mem: Vec::new(),
            file: None,
            total: 0,
        }
    }

    async fn push(&mut self, bytes: &[u8]) -> Result<(), ServeError> {
        if bytes.is_empty() {
            return Ok(());
        }
        if self.file.is_none() {
            if let Some(thresh) = self.threshold {
                if self.mem.len().saturating_add(bytes.len()) > thresh {
                    let (path, f) = create_spool_file(self.spool_dir.as_deref())?;
                    // Store immediately before awaiting writes so Drop/cleanup always
                    // removes the temp file on write error or task cancellation.
                    self.file = Some((path, f));
                    if !self.mem.is_empty() {
                        if let Some((_, ref mut file)) = self.file {
                            file.write_all(&self.mem).await?;
                        }
                        self.mem.clear();
                        self.mem.shrink_to_fit();
                    }
                }
            }
        }
        if let Some((_, ref mut f)) = self.file {
            f.write_all(bytes).await?;
        } else {
            self.mem.extend_from_slice(bytes);
        }
        self.total = self.total.saturating_add(bytes.len() as u64);
        Ok(())
    }

    fn cleanup(&mut self) {
        if let Some((path, _)) = self.file.take() {
            let _ = std::fs::remove_file(path);
        }
    }

    async fn finish(mut self, until_eof: bool) -> Result<Body, ServeError> {
        if let Some((_, ref mut f)) = self.file {
            f.flush().await?;
        }
        if let Some((path, f)) = self.file.take() {
            drop(f);
            return Ok(Body::Spooled(SpooledBody::new(path, self.total)));
        }
        let mem = std::mem::take(&mut self.mem);
        if mem.is_empty() {
            Ok(Body::Empty)
        } else if until_eof {
            Ok(Body::UntilEof(mem))
        } else {
            Ok(Body::Bytes(mem))
        }
    }
}

impl Drop for BodySink {
    fn drop(&mut self) {
        self.cleanup();
    }
}

/// Generate 128 bits of CSPRNG randomness encoded as 32 lowercase hex chars
/// using `yindle_sys::fill_random` (zero per-call `/dev/urandom` FDs; `CRYPTO-34`).
fn random_u128_hex() -> io::Result<String> {
    let mut raw = [0u8; 16];
    sys::fill_random(&mut raw)?;
    let mut hex = String::with_capacity(32);
    for b in raw {
        let _ = write!(hex, "{b:02x}");
    }
    Ok(hex)
}

fn create_spool_file(dir: Option<&Path>) -> io::Result<(PathBuf, tokio::fs::File)> {
    let base = dir.map_or_else(std::env::temp_dir, Path::to_path_buf);
    for _ in 0..16 {
        let suffix = random_u128_hex()?;
        let path = base.join(format!("yindle-http-body-{suffix}.tmp"));
        let mut opts = std::fs::OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        {
            opts.mode(0o600).custom_flags(O_NOFOLLOW);
        }
        match opts.open(&path) {
            Ok(f) => {
                #[cfg(unix)]
                f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
                return Ok((path, tokio::fs::File::from_std(f)));
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "unable to create unique spool file",
    ))
}

async fn read_more<R: AsyncRead + Unpin>(
    r: &mut R,
    buf: &mut ReadBuf,
    total_deadline: Instant,
    idle_timeout: Duration,
) -> Result<usize, ServeError> {
    let step_deadline = total_deadline.min(Instant::now() + idle_timeout);
    match tokio::time::timeout_at(step_deadline, r.read(&mut buf.scratch)).await {
        Ok(Ok(0)) => Ok(0),
        Ok(Ok(n)) => {
            buf.extend_from_scratch(n);
            Ok(n)
        }
        Ok(Err(e)) if e.kind() == io::ErrorKind::UnexpectedEof => Err(ServeError::Disconnect),
        Ok(Err(e)) => Err(ServeError::Io(e)),
        Err(_) => Err(ServeError::Timeout("body read deadline exceeded")),
    }
}

async fn read_exact_to_sink<R: AsyncRead + Unpin>(
    r: &mut R,
    buf: &mut ReadBuf,
    mut remaining: usize,
    deadline: Instant,
    idle_timeout: Duration,
    sink: &mut BodySink,
) -> Result<(), ServeError> {
    while remaining > 0 {
        if buf.is_empty() && read_more(r, buf, deadline, idle_timeout).await? == 0 {
            return Err(ServeError::Disconnect);
        }
        let take = remaining.min(buf.len());
        sink.push(&buf.as_slice()[..take]).await?;
        buf.consume(take);
        remaining -= take;
    }
    Ok(())
}

async fn read_to_eof_to_sink<R: AsyncRead + Unpin>(
    r: &mut R,
    buf: &mut ReadBuf,
    limit: usize,
    deadline: Instant,
    idle_timeout: Duration,
    sink: &mut BodySink,
) -> Result<(), ServeError> {
    let mut total = 0usize;
    loop {
        if !buf.is_empty() {
            let n = buf.len();
            let next = total
                .checked_add(n)
                .filter(|&sum| sum <= limit)
                .ok_or(ServeError::PayloadTooLarge)?;
            sink.push(buf.as_slice()).await?;
            buf.consume(n);
            total = next;
        }
        if read_more(r, buf, deadline, idle_timeout).await? == 0 {
            break;
        }
    }
    Ok(())
}

/// Read one `\r\n`-terminated line from `buf`/`r` in O(N) time without front-shifts.
async fn read_crlf_line<R: AsyncRead + Unpin>(
    r: &mut R,
    buf: &mut ReadBuf,
    max_len: usize,
    deadline: Instant,
    idle_timeout: Duration,
) -> Result<String, ServeError> {
    loop {
        let slice = buf.as_slice();
        if let Some(pos) = slice.windows(2).position(|w| w == b"\r\n") {
            if pos > max_len {
                return Err(ServeError::BadRequest("chunk line too long"));
            }
            if slice[..pos].contains(&b'\r') || slice[..pos].contains(&b'\n') {
                return Err(ServeError::BadRequest("bare CR/LF in chunked framing"));
            }
            let line = std::str::from_utf8(&slice[..pos])
                .map_err(|_| ServeError::BadRequest("non-UTF-8 chunk line"))?
                .to_string();
            buf.consume(pos + 2);
            return Ok(line);
        }
        if slice.len() > max_len + 2 {
            return Err(ServeError::BadRequest("chunk line too long"));
        }
        if read_more(r, buf, deadline, idle_timeout).await? == 0 {
            return Err(ServeError::Disconnect);
        }
    }
}

async fn read_chunked_to_sink<R: AsyncRead + Unpin>(
    r: &mut R,
    buf: &mut ReadBuf,
    limit: usize,
    deadline: Instant,
    idle_timeout: Duration,
    sink: &mut BodySink,
) -> Result<(), ServeError> {
    let mut total = 0usize;
    loop {
        let line = read_crlf_line(r, buf, MAX_CHUNK_LINE_LEN, deadline, idle_timeout).await?;
        let size_str = line.split(';').next().unwrap_or("");
        if size_str.is_empty() || !size_str.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(ServeError::BadRequest("bad chunk size"));
        }
        let size = usize::from_str_radix(size_str, 16)
            .map_err(|_| ServeError::BadRequest("chunk size overflow"))?;

        if size == 0 {
            // Bounded trailers strictly terminated by `\r\n`.
            let mut trailer_lines = 0usize;
            let mut trailer_bytes = 0usize;
            loop {
                let tl = read_crlf_line(r, buf, MAX_TRAILER_BYTES, deadline, idle_timeout).await?;
                if tl.is_empty() {
                    break;
                }
                // Validate every chunked trailer with RFC 9112 header-line grammar (`BUG-50`).
                if tl.starts_with([' ', '\t']) {
                    return Err(ServeError::BadRequest(
                        "obs-fold continuation rejected in chunked trailer",
                    ));
                }
                let Some((tname, raw_tval)) = tl.split_once(':') else {
                    return Err(ServeError::BadRequest("malformed chunked trailer line"));
                };
                if !is_valid_header_name(tname) {
                    return Err(ServeError::BadRequest("invalid chunked trailer name"));
                }
                let tval = raw_tval.trim_matches([' ', '\t']);
                if !is_valid_header_value(tval) {
                    return Err(ServeError::BadRequest("invalid chunked trailer value"));
                }
                trailer_lines += 1;
                if trailer_lines > MAX_TRAILER_LINES {
                    return Err(ServeError::BadRequest("too many chunked trailer lines"));
                }
                trailer_bytes = trailer_bytes
                    .checked_add(tl.len() + 2)
                    .filter(|&sum| sum <= MAX_TRAILER_BYTES)
                    .ok_or(ServeError::BadRequest("chunked trailers too large"))?;
            }
            break;
        }

        // Checked arithmetic prevents integer overflow wraparound.
        total = total
            .checked_add(size)
            .filter(|&sum| sum <= limit)
            .ok_or(ServeError::PayloadTooLarge)?;

        // Stream chunk bytes into sink in bounded increments.
        read_exact_to_sink(r, buf, size, deadline, idle_timeout, sink).await?;

        // Strictly require `\r\n` immediately following chunk data.
        while buf.len() < 2 {
            if read_more(r, buf, deadline, idle_timeout).await? == 0 {
                return Err(ServeError::Disconnect);
            }
        }
        if &buf.as_slice()[..2] != b"\r\n" {
            return Err(ServeError::BadRequest("missing CRLF after chunk data"));
        }
        buf.consume(2);
    }
    Ok(())
}

async fn write_all_timeout<W: AsyncWrite + Unpin>(
    w: &mut W,
    bytes: &[u8],
    timeout: Duration,
) -> Result<(), ServeError> {
    match tokio::time::timeout(timeout, async {
        w.write_all(bytes).await?;
        w.flush().await
    })
    .await
    {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => Err(ServeError::Io(e)),
        Err(_) => Err(ServeError::Timeout("response write deadline exceeded")),
    }
}

/// Write an HTTP response under `write_timeout`.
async fn write_response<W: AsyncWrite + Unpin>(
    w: &mut W,
    resp: &Response,
    head_only: bool,
    keep_alive: bool,
    write_timeout: Duration,
) -> Result<(), ServeError> {
    let bytes = resp.encode(head_only, keep_alive);
    write_all_timeout(w, &bytes, write_timeout).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{reason_phrase, HeaderError};
    use tokio::io::duplex;

    fn block_on<F: std::future::Future>(fut: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(fut)
    }

    async fn exchange(
        raw_req: &[u8],
        cfg: &ServerConfig,
    ) -> (String, Result<ConnectionOutcome, ServeError>) {
        let (mut client, mut server) = duplex(128 * 1024);
        let req_bytes = raw_req.to_vec();
        let cfg_clone = cfg.clone();

        let srv = tokio::spawn(async move {
            serve_connection_with_config(&mut server, &cfg_clone, |req| {
                let body = req.body.read_all().unwrap_or_default();
                let mut r = Response::with_body(StatusCode::OK, "text/plain", body);
                r.headers.set("X-Method", req.method.as_str());
                r.headers.set(
                    "X-Spooled",
                    if req.body.is_spooled() { "yes" } else { "no" },
                );
                r
            })
            .await
        });

        client.write_all(&req_bytes).await.unwrap();
        client.shutdown().await.unwrap();
        let mut resp = Vec::new();
        client.read_to_end(&mut resp).await.unwrap();
        let outcome = srv.await.unwrap();
        (String::from_utf8_lossy(&resp).into_owned(), outcome)
    }

    #[test]
    fn anti_smuggling_rejections_and_immediate_close() {
        block_on(async {
            let cfg = ServerConfig::default();

            let smuggling_cases: &[(&str, &[u8])] = &[
                (
                    "CL + TE conflict",
                    b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
                ),
                (
                    "duplicate Content-Length",
                    b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\nhello",
                ),
                (
                    "malformed Content-Length",
                    b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: +5\r\n\r\nhello",
                ),
                (
                    "unsupported Transfer-Encoding",
                    b"POST / HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n",
                ),
                (
                    "duplicate chunked TE",
                    b"POST / HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked, chunked\r\n\r\n0\r\n\r\n",
                ),
                (
                    "whitespace before colon",
                    b"GET / HTTP/1.1\r\nHost: localhost\r\nContent-Length : 0\r\n\r\n",
                ),
                (
                    "obs-fold continuation",
                    b"GET / HTTP/1.1\r\nHost: localhost\r\n folded\r\n\r\n",
                ),
                (
                    "bare LF inside headers",
                    b"GET / HTTP/1.1\nHost: localhost\r\n\r\n",
                ),
                (
                    "missing Host on HTTP/1.1",
                    b"GET / HTTP/1.1\r\nUser-Agent: test\r\n\r\n",
                ),
                (
                    "duplicate Host header",
                    b"GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n",
                ),
                (
                    "malformed Host header",
                    b"GET / HTTP/1.1\r\nHost: evil@localhost\r\n\r\n",
                ),
                (
                    "malformed request line",
                    b"GET / HTTP/1.1 EXTRA\r\nHost: localhost\r\n\r\n",
                ),
                (
                    "garbage HTTP version",
                    b"GET / BOGUS\r\nHost: localhost\r\n\r\n",
                ),
                (
                    "missing CRLF after chunk data",
                    b"POST / HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhelloXX0\r\n\r\n",
                ),
                (
                    "bad chunk size hex",
                    b"POST / HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\nZZ\r\n\r\n",
                ),
                (
                    "duplicate Authorization header",
                    b"GET / HTTP/1.1\r\nHost: localhost\r\nAuthorization: Basic Zm9vOmJhcg==\r\nAuthorization: Bearer tok\r\n\r\n",
                ),
            ];

            for (label, raw) in smuggling_cases {
                let (resp, outcome) = exchange(raw, &cfg).await;
                assert!(
                    resp.starts_with("HTTP/1.1 400 Bad Request\r\n"),
                    "{label}: expected 400, got: {resp:?}"
                );
                assert!(
                    resp.contains("Connection: close\r\n"),
                    "{label}: must close connection"
                );
                assert!(outcome.is_err(), "{label}: must return Err and close");
            }

            // Bare `\n\n` without `\r\n\r\n` is never accepted as header terminator (disconnects on EOF).
            let (_resp, outcome) = exchange(b"GET / HTTP/1.1\nHost: localhost\n\n", &cfg).await;
            assert!(matches!(outcome, Err(ServeError::Disconnect)));

            // HTTP/2.0 rejected with 505 and closed.
            let (resp505, out505) =
                exchange(b"GET / HTTP/2.0\r\nHost: localhost\r\n\r\n", &cfg).await;
            assert!(resp505.starts_with("HTTP/1.1 505 "));
            assert!(resp505.contains("Connection: close\r\n"));
            assert_eq!(out505.unwrap(), ConnectionOutcome::Closed);
        });
    }

    #[test]
    fn payload_too_large_413_content_length_chunked_and_eof() {
        block_on(async {
            let cfg = ServerConfig {
                max_body: Some(10),
                spool_threshold: None,
                ..ServerConfig::default()
            };

            // 1. Oversized Content-Length with Expect: 100-continue -> 413 WITHOUT sending 100 Continue!
            let oversized_cl = b"POST / HTTP/1.1\r\nHost: localhost\r\nExpect: 100-continue\r\nContent-Length: 100\r\n\r\n";
            let (resp, out) = exchange(oversized_cl, &cfg).await;
            assert!(!resp.contains("100 Continue"));
            assert!(resp.starts_with("HTTP/1.1 413 "));
            assert!(resp.contains("Connection: close\r\n"));
            assert!(matches!(out, Err(ServeError::PayloadTooLarge)));

            // 2. Oversized chunked body -> 413 + close.
            let oversized_chunked = b"POST / HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n6\r\n123456\r\n6\r\n789012\r\n0\r\n\r\n";
            let (resp, out) = exchange(oversized_chunked, &cfg).await;
            assert!(resp.starts_with("HTTP/1.1 413 "));
            assert!(matches!(out, Err(ServeError::PayloadTooLarge)));

            // 3. Overflowing chunk size (usize::MAX) -> 413 or 400 (never panics!).
            let overflow_chunk = b"POST / HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffff\r\n";
            let (resp, out) = exchange(overflow_chunk, &cfg).await;
            assert!(resp.starts_with("HTTP/1.1 413 "));
            assert!(matches!(out, Err(ServeError::PayloadTooLarge)));

            // 4. Oversized close-delimited body -> 413.
            let oversized_eof =
                b"POST / HTTP/1.0\r\nContent-Type: text/plain\r\n\r\n0123456789EXTRA";
            let (resp, out) = exchange(oversized_eof, &cfg).await;
            assert!(resp.starts_with("HTTP/1.1 413 "));
            assert!(matches!(out, Err(ServeError::PayloadTooLarge)));

            // 5. Exact limit close-delimited body succeeds (no off-by-one!).
            let exact_limit_eof = b"POST / HTTP/1.0\r\nContent-Type: text/plain\r\n\r\n0123456789";
            let (resp, out) = exchange(exact_limit_eof, &cfg).await;
            assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"));
            assert!(resp.ends_with("0123456789"));
            assert_eq!(out.unwrap(), ConnectionOutcome::Closed);
        });
    }

    #[test]
    fn chunked_trailers_bounded_and_valid_chunked_with_100_continue() {
        block_on(async {
            let cfg = ServerConfig::default();

            // Valid chunked body with chunk-extension, 100-continue, and 2 trailers.
            let raw = b"POST /ipp HTTP/1.1\r\nHost: localhost\r\nExpect: 100-continue\r\nTransfer-Encoding: chunked\r\n\r\n5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\nX-Trailer-1: a\r\nX-Trailer-2: b\r\n\r\n";
            let (resp, out) = exchange(raw, &cfg).await;
            assert!(resp.starts_with("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\n"));
            assert!(resp.ends_with("hello world"));
            assert_eq!(out.unwrap(), ConnectionOutcome::Closed);

            // Too many trailer lines (> MAX_TRAILER_LINES) rejected with 400.
            let mut bad_tr =
                b"POST / HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n"
                    .to_vec();
            for i in 0..=MAX_TRAILER_LINES {
                bad_tr.extend_from_slice(format!("X-T{i}: 1\r\n").as_bytes());
            }
            bad_tr.extend_from_slice(b"\r\n");
            let (resp, out) = exchange(&bad_tr, &cfg).await;
            assert!(resp.starts_with("HTTP/1.1 400 "));
            assert!(matches!(out, Err(ServeError::BadRequest(_))));

            // Oversized header block -> 431 + close.
            let mut huge_hdr = b"GET / HTTP/1.1\r\nHost: localhost\r\nX-Pad: ".to_vec();
            huge_hdr.resize(MAX_HEADER_BLOCK + 100, b'a');
            huge_hdr.extend_from_slice(b"\r\n\r\n");
            let (resp, out) = exchange(&huge_hdr, &cfg).await;
            assert!(resp.starts_with("HTTP/1.1 431 "));
            assert!(matches!(out, Err(ServeError::HeaderTooLarge)));
        });
    }

    #[test]
    fn slowloris_header_timeout_and_body_timeout() {
        block_on(async {
            let cfg = ServerConfig {
                header_timeout: Duration::from_millis(80),
                body_timeout: Duration::from_millis(80),
                ..ServerConfig::default()
            };

            // 1. Slowloris header trickle -> 408 Request Timeout.
            let (mut cli, mut srv) = duplex(4096);
            let cfg1 = cfg.clone();
            let handle = tokio::spawn(async move {
                serve_connection_with_config(&mut srv, &cfg1, |_| Response::status(StatusCode::OK))
                    .await
            });
            cli.write_all(b"GET / HTTP/1.1\r\nHost: local")
                .await
                .unwrap();
            let mut resp = Vec::new();
            cli.read_to_end(&mut resp).await.unwrap();
            let out = handle.await.unwrap();
            assert!(String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 408 "));
            assert!(matches!(out, Err(ServeError::Timeout(_))));

            // 2. Slow POST body stall -> 408 Request Timeout.
            let (mut cli2, mut srv2) = duplex(4096);
            let handle2 = tokio::spawn(async move {
                serve_connection_with_config(&mut srv2, &cfg, |_| Response::status(StatusCode::OK))
                    .await
            });
            cli2.write_all(b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 100\r\n\r\nabc")
                .await
                .unwrap();
            let mut resp2 = Vec::new();
            cli2.read_to_end(&mut resp2).await.unwrap();
            let out2 = handle2.await.unwrap();
            assert!(String::from_utf8_lossy(&resp2).starts_with("HTTP/1.1 408 "));
            assert!(matches!(out2, Err(ServeError::Timeout(_))));
        });
    }

    #[test]
    fn large_body_spools_to_temp_file_and_cleans_up_or_persists() {
        block_on(async {
            let dir =
                std::env::temp_dir().join(format!("yindle-httpd-spool-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();

            let cfg = ServerConfig {
                max_body: Some(1024 * 1024),
                spool_threshold: Some(32),
                spool_dir: Some(dir.clone()),
                ..ServerConfig::default()
            };

            let payload = vec![b'P'; 256];
            let mut raw = format!(
                "POST /printers/lp HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n",
                payload.len()
            )
            .into_bytes();
            raw.extend_from_slice(&payload);

            let (mut cli, mut srv) = duplex(64 * 1024);
            let persist_dest = dir.join("persisted.job");
            let dest_clone = persist_dest.clone();
            let handle = tokio::spawn(async move {
                serve_connection_with_config(&mut srv, &cfg, move |req| {
                    assert!(req.body.is_spooled());
                    assert_eq!(req.body.byte_len(), 256);
                    assert_eq!(req.body.as_bytes(), &[] as &[u8]);
                    let sp_path = req.body.spooled_path().unwrap().to_path_buf();
                    #[cfg(unix)]
                    {
                        let mode = std::fs::symlink_metadata(&sp_path)
                            .unwrap()
                            .permissions()
                            .mode()
                            & 0o777;
                        assert_eq!(mode, 0o600);
                    }
                    let bytes = req.body.read_all().unwrap();
                    assert_eq!(bytes.len(), 256);
                    let sp = req.body.into_spooled().unwrap();
                    assert!(!sp.is_empty());
                    assert!(sp.open().is_ok());
                    sp.persist(&dest_clone).unwrap();
                    Response::status(StatusCode::OK)
                })
                .await
            });

            cli.write_all(&raw).await.unwrap();
            cli.shutdown().await.unwrap();
            let mut resp = Vec::new();
            cli.read_to_end(&mut resp).await.unwrap();
            handle.await.unwrap().unwrap();
            assert!(String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 200 OK"));
            assert_eq!(std::fs::read(&persist_dest).unwrap(), payload);

            // Auto-cleanup on Drop when not persisted.
            let (resp2, out2) = exchange(
                &raw,
                &ServerConfig {
                    spool_threshold: Some(32),
                    spool_dir: Some(dir.clone()),
                    ..ServerConfig::default()
                },
            )
            .await;
            assert!(resp2.contains("X-Spooled: yes\r\n"));
            assert_eq!(out2.unwrap(), ConnectionOutcome::Closed);

            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    #[test]
    fn keep_alive_rfc2817_upgrade_leftover_and_prefixed_stream() {
        block_on(async {
            // 1. Keep-alive serves 2 requests on one connection when enabled.
            let cfg_ka = ServerConfig::default();
            let two_reqs = b"GET /a HTTP/1.1\r\nHost: localhost\r\n\r\nHEAD /b HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
            let (resp, out) = exchange(two_reqs, &cfg_ka).await;
            assert_eq!(resp.matches("HTTP/1.1 200 OK").count(), 2);
            assert_eq!(out.unwrap(), ConnectionOutcome::Closed);

            // 2. KeepAlive = false closes after 1st request with Connection: close.
            let cfg_noka = ServerConfig {
                keep_alive: false,
                ..ServerConfig::default()
            };
            let (resp_no, out_no) = exchange(two_reqs, &cfg_noka).await;
            assert_eq!(resp_no.matches("HTTP/1.1 200 OK").count(), 1);
            assert!(resp_no.contains("Connection: close\r\n"));
            assert_eq!(out_no.unwrap(), ConnectionOutcome::Closed);

            // 3. RFC 2817 Upgrade preserves pipelined ClientHello bytes in leftover!
            let (mut cli, mut srv) = duplex(4096);
            let cfg_up = ServerConfig::default();
            let handle = tokio::spawn(async move {
                serve_connection_with_config(&mut srv, &cfg_up, |req| {
                    assert!(req.wants_tls_upgrade);
                    Response::status(StatusCode::SWITCHING_PROTOCOLS)
                })
                .await
            });
            cli.write_all(b"OPTIONS * HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: TLS/1.2\r\n\r\nCLIENT_HELLO_BYTES")
                .await
                .unwrap();
            let outcome = handle.await.unwrap().unwrap();
            let mut resp101 = vec![0u8; 512];
            let n = cli.read(&mut resp101).await.unwrap();
            let text101 = String::from_utf8_lossy(&resp101[..n]);
            assert!(text101.starts_with("HTTP/1.1 101 Switching Protocols\r\n"));
            assert!(text101.contains("Connection: Upgrade\r\n"));
            assert!(text101.contains("Upgrade: TLS/1.2\r\n"));
            assert!(!text101.contains("Content-Length:"));

            let ConnectionOutcome::UpgradeTls { leftover } = outcome else {
                panic!("expected UpgradeTls");
            };
            assert_eq!(leftover, b"CLIENT_HELLO_BYTES");

            // Verify PrefixedStream yields leftover bytes then live stream bytes + supports writes.
            let (mut peer, inner) = duplex(4096);
            let mut prefixed = PrefixedStream::new(leftover, inner);
            assert_eq!(prefixed.remaining_prefix(), b"CLIENT_HELLO_BYTES");
            peer.write_all(b"_TAIL").await.unwrap();
            peer.shutdown().await.unwrap();
            let mut combined = Vec::new();
            prefixed.read_to_end(&mut combined).await.unwrap();
            assert_eq!(combined, b"CLIENT_HELLO_BYTES_TAIL");
            prefixed.write_all(b"ACK").await.unwrap();
            prefixed.flush().await.unwrap();
            prefixed.shutdown().await.unwrap();
            let mut ack = Vec::new();
            peer.read_to_end(&mut ack).await.unwrap();
            assert_eq!(ack, b"ACK");
            let _ = prefixed.into_inner();

            // 4. I-11: RFC 2817 upgrade requires `Connection: Upgrade` alongside `Upgrade: TLS/1.x`.
            let without_conn =
                parse_request_head("OPTIONS * HTTP/1.1\r\nHost: localhost\r\nUpgrade: TLS/1.2")
                    .unwrap();
            assert!(!without_conn.wants_tls_upgrade);
            let with_conn_other = parse_request_head(
                "OPTIONS * HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\nUpgrade: TLS/1.2",
            )
            .unwrap();
            assert!(!with_conn_other.wants_tls_upgrade);
            let with_conn_upgrade = parse_request_head(
                "OPTIONS * HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive, Upgrade\r\nUpgrade: h2c, TLS/1.2",
            )
            .unwrap();
            assert!(with_conn_upgrade.wants_tls_upgrade);
        });
    }

    #[test]
    fn host_validator_headers_security_and_legacy_wrappers() {
        // Host validation (DNS rebinding defense).
        let aliases = vec!["*.corp.example".to_string(), "print.local".to_string()];
        assert!(validate_host(
            "localhost:631",
            Some("srv.example"),
            &aliases
        ));
        assert!(validate_host(
            "127.0.0.1:631",
            Some("srv.example"),
            &aliases
        ));
        assert!(validate_host(
            "127.0.0.2:631",
            Some("srv.example"),
            &aliases
        ));
        assert!(validate_host("[::1]:631", Some("srv.example"), &aliases));
        assert!(validate_host(
            "[0000::1]:631",
            Some("srv.example"),
            &aliases
        ));
        assert!(validate_host("srv.example.", Some("srv.example"), &aliases));
        assert!(validate_host(
            "cups.corp.example:631",
            Some("srv.example"),
            &aliases
        ));
        assert!(validate_host("print.local", Some("srv.example"), &aliases));
        assert!(!validate_host(
            "evil.attacker.com",
            Some("srv.example"),
            &aliases
        ));
        assert!(!validate_host(
            "corp.example",
            Some("srv.example"),
            &aliases
        ));
        assert!(!validate_host(
            "[::1]:notaport",
            Some("srv.example"),
            &aliases
        ));
        assert!(!validate_host("bad/path", Some("srv.example"), &aliases));
        assert!(validate_host("anything.tld", None, &["*".to_string()]));

        // HostValidator wired into ServerConfig rejects rebinding attempts with 400.
        block_on(async {
            let cfg = ServerConfig {
                host_validator: Some(HostValidator::new(Some("print.internal".into()), vec![])),
                ..ServerConfig::default()
            };
            let (resp, out) =
                exchange(b"GET / HTTP/1.1\r\nHost: rebind.evil.com\r\n\r\n", &cfg).await;
            assert!(resp.starts_with("HTTP/1.1 400 "));
            assert!(out.is_err());

            // Legacy serve_connection + ServerOptions + read_body wrapper smoke test.
            let opts = ServerOptions::default();
            assert_eq!(opts.max_body, DEFAULT_MAX_BODY);
            let (mut cli, mut srv) = duplex(4096);
            let h = tokio::spawn(async move {
                serve_connection(&mut srv, &opts, |req| {
                    assert_eq!(req.content_type(), Some("application/ipp"));
                    assert_eq!(req.content_length(), Some(3));
                    assert!(!req.body.is_empty());
                    Response::ipp(StatusCode::OK, req.body.as_bytes().to_vec())
                })
                .await
            });
            cli.write_all(b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/ipp\r\nContent-Length: 3\r\nConnection: close\r\n\r\nabc")
                .await
                .unwrap();
            let mut r = Vec::new();
            cli.read_to_end(&mut r).await.unwrap();
            h.await.unwrap().unwrap();
            assert!(String::from_utf8_lossy(&r).ends_with("abc"));

            // Direct read_body wrapper.
            let (mut c2, mut s2) = duplex(4096);
            c2.write_all(b"xy").await.unwrap();
            let mut req =
                parse_request_head("POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2")
                    .unwrap();
            let mut vbuf = Vec::new();
            read_body(&mut s2, &mut vbuf, &mut req, 0).await.unwrap();
            assert_eq!(req.body.as_bytes(), b"xy");
        });

        // Header CRLF injection blocking & security headers.
        assert!(validate_host("anything.tld", None, &["*".to_string()]));
    }

    #[test]
    fn headers_crlf_defense_security_headers_and_tables() {
        let mut h = Headers::new();
        h.set("X-Good", "ok");
        h.set("X-Good", "bad\r\nInjected: 1"); // refused, preserves "ok"!
        assert_eq!(h.get("X-Good"), Some("ok"));
        h.push("Bad Name", "val");
        assert!(!h.contains("Bad Name"));
        assert_eq!(h.try_set("X-Nul", "a\0b"), Err(HeaderError::InvalidValue));
        assert_eq!(h.try_push("", "a"), Err(HeaderError::InvalidName));
        h.remove("X-Good");
        assert!(!h.contains("X-Good"));

        let resp = Response::with_body(StatusCode::OK, "text/html", b"<h1>hi</h1>".to_vec())
            .with_security_headers();
        let encoded = String::from_utf8(resp.encode(false, true)).unwrap();
        assert!(encoded.contains("X-Content-Type-Options: nosniff\r\n"));
        assert!(encoded.contains("X-Frame-Options: DENY\r\n"));
        assert!(encoded
            .contains("Content-Security-Policy: default-src 'self'; frame-ancestors 'none'\r\n"));
        assert!(encoded.contains("Referrer-Policy: no-referrer\r\n"));

        // Exercise Method::parse/as_str and reason_phrase table.
        for m in [
            "OPTIONS", "GET", "HEAD", "POST", "PUT", "DELETE", "TRACE", "CONNECT", "CUSTOM",
        ] {
            let parsed = Method::parse(m);
            let _ = parsed.as_str();
        }
        for code in [
            100, 101, 200, 201, 202, 204, 206, 301, 302, 303, 304, 307, 400, 401, 403, 404, 405,
            408, 411, 413, 414, 417, 426, 429, 431, 500, 501, 502, 503, 505, 418,
        ] {
            assert_ne!(reason_phrase(code), "");
        }
    }

    #[test]
    fn edge_cases_truncation_spool_rollback_and_framing_limits() {
        // Header error branches.
        let mut h = Headers::new();
        assert_eq!(h.try_set("Bad Name", "v"), Err(HeaderError::InvalidName));
        assert_eq!(
            h.try_push("X-Ok", "bad\nval"),
            Err(HeaderError::InvalidValue)
        );
        // HTTP-06: Response always computes Content-Length from body.len(), ignoring caller CL.
        let mut explicit_cl = Response::status(StatusCode::OK);
        explicit_cl.headers.set("Content-Length", "999");
        let encoded_cl = String::from_utf8(explicit_cl.encode(false, true)).unwrap();
        assert!(encoded_cl.contains("Content-Length: 0\r\n"));
        assert!(!encoded_cl.contains("Content-Length: 999"));

        // Body & Request helper edge cases.
        assert_eq!(Body::Empty.read_all().unwrap(), Vec::<u8>::new());
        assert_eq!(Body::Bytes(vec![1]).spooled_path(), None);
        assert!(Body::Bytes(vec![1]).into_spooled().is_none());
        let mut bad_cl_req = parse_request_head("POST / HTTP/1.1\r\nHost: localhost").unwrap();
        bad_cl_req.headers.push("Content-Length", "1");
        bad_cl_req.headers.push("Content-Length", "2");
        assert_eq!(bad_cl_req.content_length(), None);
        bad_cl_req.headers.remove("Content-Length");
        bad_cl_req.headers.set("Content-Length", "abc");
        assert_eq!(bad_cl_req.content_length(), None);

        // Host header syntax edge cases.
        assert!(!validate_host("", None, &[]));
        assert!(!validate_host("[not-v6]", None, &[]));
        assert!(validate_host("[::1]", None, &[]));
        assert!(!validate_host("::1", None, &[]));
        assert!(!validate_host("host:abc", None, &[]));
        assert!(!validate_host("bad$host", None, &[]));
        assert!(!validate_host("foo.example", Some(""), &[]));

        // ServerOptions with explicit non-zero max_body converts cleanly.
        let explicit_opts = ServerOptions {
            max_body: 4096,
            ..ServerOptions::default()
        };
        assert_eq!(ServerConfig::from(&explicit_opts).max_body, Some(4096));

        block_on(async {
            let cfg = ServerConfig::default();

            // 1. Truncated Content-Length body returns Disconnect (never silently truncates!).
            let (_r, out) = exchange(
                b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 50\r\n\r\nshort",
                &cfg,
            )
            .await;
            assert!(matches!(out, Err(ServeError::Disconnect)));

            // 2. Truncated chunked body (EOF before chunk size / before chunk CRLF).
            let (_r, out) = exchange(
                b"POST / HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello",
                &cfg,
            )
            .await;
            assert!(matches!(out, Err(ServeError::Disconnect)));
            let (_r, out) = exchange(
                b"POST / HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n5",
                &cfg,
            )
            .await;
            assert!(matches!(out, Err(ServeError::Disconnect)));

            // 3. Oversized chunk-size line (> 64 bytes), bare LF in chunk line, oversized trailers.
            let long_chunk = format!(
                "POST / HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n1;{}\r\na\r\n0\r\n\r\n",
                "x".repeat(80)
            );
            let (resp, out) = exchange(long_chunk.as_bytes(), &cfg).await;
            assert!(resp.starts_with("HTTP/1.1 400 "));
            assert!(matches!(out, Err(ServeError::BadRequest(_))));

            let (resp, out) = exchange(
                b"POST / HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n1\n\r\na\r\n0\r\n\r\n",
                &cfg,
            )
            .await;
            assert!(resp.starts_with("HTTP/1.1 400 "));
            assert!(matches!(out, Err(ServeError::BadRequest(_))));

            let mut big_trailer =
                b"POST / HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n"
                    .to_vec();
            for i in 0..4 {
                big_trailer
                    .extend_from_slice(format!("X-Big-{i}: {}\r\n", "z".repeat(3000)).as_bytes());
            }
            big_trailer.extend_from_slice(b"\r\n");
            let (resp, out) = exchange(&big_trailer, &cfg).await;
            assert!(resp.starts_with("HTTP/1.1 400 "));
            assert!(matches!(out, Err(ServeError::BadRequest(_))));

            // 4. HTTP/0.9 with no headers succeeds; HTTP/0.9 with headers rejected with 400.
            let (resp09, out09) = exchange(b"GET /legacy\r\n\r\n", &cfg).await;
            assert!(resp09.starts_with("HTTP/1.1 200 OK"));
            assert_eq!(out09.unwrap(), ConnectionOutcome::Closed);
            let (resp09_bad, out09_bad) =
                exchange(b"GET /legacy\r\nHost: localhost\r\n\r\n", &cfg).await;
            assert!(resp09_bad.starts_with("HTTP/1.1 400 "));
            assert!(out09_bad.is_err());
        });
    }

    #[test]
    fn idle_write_timeouts_and_spool_error_cleanup() {
        block_on(async {
            // 5. Idle timeout before first byte returns Disconnect cleanly.
            let idle_cfg = ServerConfig {
                idle_timeout: Duration::from_millis(40),
                ..ServerConfig::default()
            };
            let (_cli_idle, mut srv_idle) = duplex(1024);
            let out_idle = serve_connection_with_config(&mut srv_idle, &idle_cfg, |_| {
                Response::status(StatusCode::OK)
            })
            .await;
            assert!(matches!(out_idle, Err(ServeError::Disconnect)));

            // 6. Legacy serve_connection returns Err(Disconnect) on valid RFC 2817 upgrade.
            let (mut cli_u, mut srv_u) = duplex(4096);
            let h_u = tokio::spawn(async move {
                serve_connection(&mut srv_u, &ServerOptions::default(), |_| {
                    Response::status(StatusCode::SWITCHING_PROTOCOLS)
                })
                .await
            });
            cli_u
                .write_all(
                    b"OPTIONS * HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: TLS/1.2\r\n\r\n",
                )
                .await
                .unwrap();
            assert!(matches!(h_u.await.unwrap(), Err(ServeError::Disconnect)));

            // 7. Spooled body cleanup when chunked body errors mid-stream + persist failure rollback
            //    + ReadBuf compaction across > 4096 byte reads.
            let dir =
                std::env::temp_dir().join(format!("yindle-httpd-edge-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();

            let spool_cfg = ServerConfig {
                max_body: Some(64 * 1024),
                spool_threshold: Some(100),
                spool_dir: Some(dir.clone()),
                ..ServerConfig::default()
            };

            // Multi-chunk body > 5 KiB exercises ReadBuf compaction and BodySink spill from mem -> file.
            let (mut cli_s, mut srv_s) = duplex(16 * 1024);
            let h_s = tokio::spawn(async move {
                serve_connection_with_config(&mut srv_s, &spool_cfg, |req| {
                    let sp = req.body.into_spooled().unwrap();
                    // Persist to non-existent directory fails AND restores path so Drop cleans up!
                    assert!(sp
                        .persist(Path::new("/nonexistent-dir-yindle-xyz/file"))
                        .is_err());
                    Response::status(StatusCode::OK)
                })
                .await
            });
            cli_s
                .write_all(b"POST / HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n32\r\n")
                .await
                .unwrap();
            cli_s.write_all(&[b'A'; 50]).await.unwrap();
            cli_s.write_all(b"\r\n1400\r\n").await.unwrap();
            cli_s.write_all(&[b'B'; 0x1400]).await.unwrap();
            cli_s.write_all(b"\r\n0\r\n\r\n").await.unwrap();
            cli_s.shutdown().await.unwrap();
            let mut r_s = Vec::new();
            cli_s.read_to_end(&mut r_s).await.unwrap();
            assert!(String::from_utf8_lossy(&r_s).starts_with("HTTP/1.1 200 OK"));
            h_s.await.unwrap().unwrap();

            // Mid-body failure after spooling cleans up temp file automatically.
            let fail_cfg = ServerConfig {
                max_body: Some(64 * 1024),
                spool_threshold: Some(16),
                spool_dir: Some(dir.clone()),
                ..ServerConfig::default()
            };
            let (_rf, out_f) = exchange(
                b"POST / HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n20\r\n01234567890123456789012345678901XX",
                &fail_cfg,
            )
            .await;
            assert!(matches!(out_f, Err(ServeError::BadRequest(_))));
            // All temp spool files were cleaned up!
            assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
            let _ = std::fs::remove_dir_all(&dir);

            // 8. Write timeout when peer refuses to read a response larger than duplex buffer.
            let write_cfg = ServerConfig {
                write_timeout: Duration::from_millis(40),
                ..ServerConfig::default()
            };
            let (mut cli_w, mut srv_w) = duplex(64);
            let h_w = tokio::spawn(async move {
                serve_connection_with_config(&mut srv_w, &write_cfg, |_| {
                    Response::with_body(StatusCode::OK, "application/octet-stream", vec![0u8; 4096])
                })
                .await
            });
            cli_w
                .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .await
                .unwrap();
            // Intentionally never read from cli_w so server write blocks past 40ms.
            let out_w = h_w.await.unwrap();
            assert!(matches!(out_w, Err(ServeError::Timeout(_))));
        });
    }

    #[test]
    fn spooled_body_cleaned_up_on_task_cancel() {
        block_on(async {
            let dir =
                std::env::temp_dir().join(format!("yindle-httpd-cancel-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();

            let cancel_cfg = ServerConfig {
                max_body: Some(64 * 1024),
                spool_threshold: Some(16),
                spool_dir: Some(dir.clone()),
                ..ServerConfig::default()
            };
            let (mut cli_c, mut srv_c) = duplex(4096);
            let h_c = tokio::spawn(async move {
                serve_connection_with_config(&mut srv_c, &cancel_cfg, |_| {
                    Response::status(StatusCode::OK)
                })
                .await
            });
            cli_c
                .write_all(b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 1000\r\n\r\n01234567890123456789012345678901")
                .await
                .unwrap();
            for _ in 0..50 {
                if std::fs::read_dir(&dir).unwrap().count() > 0 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
            h_c.abort();
            let _ = h_c.await;
            assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    #[test]
    fn http01_precheck_rejects_before_body_spool_and_supports_tighter_body_cap() {
        block_on(async {
            let dir =
                std::env::temp_dir().join(format!("yindle-httpd-http01-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();

            let cfg = ServerConfig {
                max_body: Some(64 * 1024),
                spool_threshold: Some(16),
                spool_dir: Some(dir.clone()),
                ..ServerConfig::default()
            };

            // 1. Precheck rejects POST with pending 64 KiB body + Expect: 100-continue ->
            //    returns 401 + Connection: close WITHOUT emitting 100 Continue, WITHOUT
            //    spooling any file, and WITHOUT invoking the handler.
            let (mut cli, mut srv) = duplex(64 * 1024);
            let cfg1 = cfg.clone();
            let h = tokio::spawn(async move {
                serve_connection_with_precheck(
                    &mut srv,
                    &cfg1,
                    |_req| async move {
                        let mut r = Response::status(StatusCode::UNAUTHORIZED);
                        r.headers.set("WWW-Authenticate", "Basic realm=\"CUPS\"");
                        PrecheckDecision::<String>::respond(r)
                    },
                    |_req, _state| async move {
                        panic!("handler must not run when precheck rejects");
                    },
                )
                .await
            });
            cli.write_all(
                b"POST /admin HTTP/1.1\r\nHost: localhost\r\nExpect: 100-continue\r\nContent-Length: 32768\r\n\r\n",
            )
            .await
            .unwrap();
            let mut raw = Vec::new();
            cli.read_to_end(&mut raw).await.unwrap();
            let out = h.await.unwrap();
            assert_eq!(out.unwrap(), ConnectionOutcome::Closed);
            let text = String::from_utf8_lossy(&raw);
            assert!(!text.contains("100 Continue"));
            assert!(text.starts_with("HTTP/1.1 401 Unauthorized\r\n"));
            assert!(text.contains("Connection: close\r\n"));
            assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);

            // 2. Precheck returning 426 with `Connection: Upgrade` on a pending-body POST
            //    appends `close` to `Connection` and closes the connection cleanly.
            let (mut cli426, mut srv426) = duplex(4096);
            let cfg426 = cfg.clone();
            let h426 = tokio::spawn(async move {
                serve_connection_with_precheck(
                    &mut srv426,
                    &cfg426,
                    |_req| async move {
                        let mut r = Response::status(StatusCode::UPGRADE_REQUIRED);
                        r.headers.set("Connection", "Upgrade");
                        r.headers.set("Upgrade", "TLS/1.2");
                        PrecheckDecision::<()>::respond(r)
                    },
                    |_req, ()| async move { Response::status(StatusCode::OK) },
                )
                .await
            });
            cli426
                .write_all(
                    b"POST /admin HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
                )
                .await
                .unwrap();
            let mut raw426 = Vec::new();
            cli426.read_to_end(&mut raw426).await.unwrap();
            assert_eq!(h426.await.unwrap().unwrap(), ConnectionOutcome::Closed);
            let text426 = String::from_utf8_lossy(&raw426);
            assert!(text426.starts_with("HTTP/1.1 426 Upgrade Required\r\n"));
            assert!(text426.contains("Connection: Upgrade, close\r\n"));

            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    #[test]
    fn http01_precheck_keepalive_state_policy_cap_and_upgrade() {
        block_on(async {
            let cfg = ServerConfig {
                max_body: Some(64 * 1024),
                spool_threshold: None,
                ..ServerConfig::default()
            };

            // 3. Precheck rejecting GET (no pending body) preserves keep-alive for next request,
            //    and passes authenticated state + tighter BodyPolicy::max_body to handler.
            let (mut cli_ka, mut srv_ka) = duplex(4096);
            let cfg_ka = cfg.clone();
            let h_ka = tokio::spawn(async move {
                serve_connection_with_precheck(
                    &mut srv_ka,
                    &cfg_ka,
                    |req| async move {
                        if req.uri == "/secret" {
                            return PrecheckDecision::respond(Response::status(
                                StatusCode::FORBIDDEN,
                            ));
                        }
                        PrecheckDecision::allow(
                            req,
                            "alice".to_string(),
                            BodyPolicy {
                                max_body: Some(8),
                                ..BodyPolicy::inherit()
                            },
                        )
                    },
                    |req, user| async move {
                        let mut r = Response::with_body(
                            StatusCode::OK,
                            "text/plain",
                            req.body.read_all().unwrap_or_default(),
                        );
                        r.headers.set("X-User", user);
                        r
                    },
                )
                .await
            });
            cli_ka
                .write_all(
                    b"GET /secret HTTP/1.1\r\nHost: localhost\r\n\r\n\
                      POST /ok HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\n\r\nping\
                      POST /too-big HTTP/1.1\r\nHost: localhost\r\nContent-Length: 12\r\n\r\n0123456789ab",
                )
                .await
                .unwrap();
            cli_ka.shutdown().await.unwrap();
            let mut raw_ka = Vec::new();
            cli_ka.read_to_end(&mut raw_ka).await.unwrap();
            assert!(matches!(
                h_ka.await.unwrap(),
                Err(ServeError::PayloadTooLarge)
            ));
            let text_ka = String::from_utf8_lossy(&raw_ka);
            assert!(text_ka.contains("HTTP/1.1 403 Forbidden\r\n"));
            assert!(text_ka.contains("HTTP/1.1 200 OK\r\n"));
            assert!(text_ka.contains("X-User: alice\r\n"));
            assert!(text_ka.contains("ping"));
            assert!(text_ka.contains("HTTP/1.1 413 "));
        });
    }

    #[test]
    fn http01_precheck_upgrade_and_unlimited_cfg_policy_cap() {
        block_on(async {
            let cfg = ServerConfig::default();

            // 4. Precheck answering 101 on RFC 2817 OPTIONS * triggers UpgradeTls cleanly.
            let (mut cli_up, mut srv_up) = duplex(4096);
            let cfg_up = cfg.clone();
            let h_up = tokio::spawn(async move {
                serve_connection_with_precheck(
                    &mut srv_up,
                    &cfg_up,
                    |req| async move {
                        if req.wants_tls_upgrade {
                            PrecheckDecision::<()>::respond(Response::status(
                                StatusCode::SWITCHING_PROTOCOLS,
                            ))
                        } else {
                            PrecheckDecision::continue_default(req)
                        }
                    },
                    |_req, ()| async move { Response::status(StatusCode::OK) },
                )
                .await
            });
            cli_up
                .write_all(
                    b"OPTIONS * HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: TLS/1.2\r\n\r\nHELLO",
                )
                .await
                .unwrap();
            let out_up = h_up.await.unwrap().unwrap();
            assert_eq!(
                out_up,
                ConnectionOutcome::UpgradeTls {
                    leftover: b"HELLO".to_vec()
                }
            );

            // 5. None cfg.max_body still honors policy.max_body.
            let (mut cli_unlim, mut srv_unlim) = duplex(4096);
            let unlim_cfg = ServerConfig {
                max_body: None,
                spool_threshold: None,
                ..ServerConfig::default()
            };
            let h_unlim = tokio::spawn(async move {
                serve_connection_with_precheck(
                    &mut srv_unlim,
                    &unlim_cfg,
                    |req| async move {
                        PrecheckDecision::allow(
                            req,
                            (),
                            BodyPolicy {
                                max_body: Some(4),
                                ..BodyPolicy::inherit()
                            },
                        )
                    },
                    |_req, ()| async move { Response::status(StatusCode::OK) },
                )
                .await
            });
            cli_unlim
                .write_all(b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 10\r\n\r\n")
                .await
                .unwrap();
            let mut raw_u = Vec::new();
            cli_unlim.read_to_end(&mut raw_u).await.unwrap();
            assert!(matches!(
                h_unlim.await.unwrap(),
                Err(ServeError::PayloadTooLarge)
            ));
        });
    }

    #[test]
    fn http02_body_inactivity_timeout_and_active_streaming() {
        assert_eq!(DEFAULT_BODY_IDLE_TIMEOUT, Duration::from_secs(30));

        block_on(async {
            // Long total body_timeout (5s), short per-read inactivity timeout (60ms):
            // 1. Stalled zero-byte body must time out in ~60ms, NOT 5s.
            let cfg = ServerConfig {
                body_timeout: Duration::from_secs(5),
                ..ServerConfig::default()
            };
            let (mut cli, mut srv) = duplex(4096);
            let cfg1 = cfg.clone();
            let started = Instant::now();
            let h = tokio::spawn(async move {
                serve_connection_with_precheck(
                    &mut srv,
                    &cfg1,
                    |req| async move {
                        PrecheckDecision::allow(
                            req,
                            (),
                            BodyPolicy {
                                body_idle_timeout: Some(Duration::from_millis(60)),
                                ..BodyPolicy::inherit()
                            },
                        )
                    },
                    |_req, ()| async move { Response::status(StatusCode::OK) },
                )
                .await
            });
            cli.write_all(b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 1024\r\n\r\n")
                .await
                .unwrap();
            let mut resp = Vec::new();
            cli.read_to_end(&mut resp).await.unwrap();
            let out = h.await.unwrap();
            assert!(started.elapsed() < Duration::from_secs(2));
            assert!(String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 408 "));
            assert!(matches!(out, Err(ServeError::Timeout(_))));

            // 2. Actively streaming body sending bytes every 25ms (total > 80ms) succeeds
            //    under an 80ms inactivity timeout because each read resets the idle window.
            let (mut cli2, mut srv2) = duplex(4096);
            let cfg2 = cfg.clone();
            let h2 = tokio::spawn(async move {
                serve_connection_with_precheck(
                    &mut srv2,
                    &cfg2,
                    |req| async move {
                        PrecheckDecision::allow(
                            req,
                            (),
                            BodyPolicy {
                                body_timeout: Some(Duration::from_secs(2)),
                                body_idle_timeout: Some(Duration::from_millis(80)),
                                ..BodyPolicy::inherit()
                            },
                        )
                    },
                    |req, ()| async move {
                        Response::with_body(
                            StatusCode::OK,
                            "text/plain",
                            req.body.read_all().unwrap_or_default(),
                        )
                    },
                )
                .await
            });
            cli2.write_all(
                b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
            for b in b"hello" {
                tokio::time::sleep(Duration::from_millis(25)).await;
                cli2.write_all(&[*b]).await.unwrap();
            }
            let mut resp2 = Vec::new();
            cli2.read_to_end(&mut resp2).await.unwrap();
            assert_eq!(h2.await.unwrap().unwrap(), ConnectionOutcome::Closed);
            let text2 = String::from_utf8_lossy(&resp2);
            assert!(text2.starts_with("HTTP/1.1 200 OK\r\n"));
            assert!(text2.ends_with("hello"));
        });
    }

    #[test]
    fn http03_http04_http05_http06_http07_regressions() {
        block_on(async {
            let cfg = ServerConfig::default();

            // HTTP-03: HTTP/1.1 POST with Content-Type and Connection: close (no CL/TE)
            // MUST have a zero-length body immediately without waiting for EOF.
            let (mut cli11, mut srv11) = duplex(4096);
            let cfg11 = cfg.clone();
            let h11 = tokio::spawn(async move {
                serve_connection_with_config(&mut srv11, &cfg11, |req| {
                    assert!(req.body.is_empty());
                    Response::with_body(StatusCode::OK, "text/plain", b"empty".to_vec())
                })
                .await
            });
            cli11
                .write_all(
                    b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n",
                )
                .await
                .unwrap();
            // Do NOT shutdown cli11 — server must reply immediately instead of hanging for EOF!
            let mut resp11 = Vec::new();
            tokio::time::timeout(Duration::from_secs(1), cli11.read_to_end(&mut resp11))
                .await
                .expect("HTTP/1.1 without CL/TE must not block waiting for EOF")
                .unwrap();
            assert_eq!(h11.await.unwrap().unwrap(), ConnectionOutcome::Closed);
            assert!(String::from_utf8_lossy(&resp11).ends_with("empty"));

            // HTTP-04: Spool filenames use 128-bit CSPRNG random 32-hex-char suffix.
            let dir =
                std::env::temp_dir().join(format!("yindle-httpd-http04-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let (p1, f1) = create_spool_file(Some(&dir)).unwrap();
            let (p2, f2) = create_spool_file(Some(&dir)).unwrap();
            drop((f1, f2));
            assert_ne!(p1, p2);
            for p in [&p1, &p2] {
                let name = p.file_name().unwrap().to_str().unwrap();
                let hex = name
                    .strip_prefix("yindle-http-body-")
                    .and_then(|s| s.strip_suffix(".tmp"))
                    .expect("expected yindle-http-body-<hex>.tmp");
                assert_eq!(hex.len(), 32);
                assert!(hex.bytes().all(|b| b.is_ascii_hexdigit()));
            }
            let _ = std::fs::remove_dir_all(&dir);

            // HTTP-05: Empty elements in Transfer-Encoding lists rejected with 400.
            for raw in [
                &b"POST / HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: ,chunked\r\n\r\n0\r\n\r\n"[..],
                &b"POST / HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked,\r\n\r\n0\r\n\r\n"[..],
                &b"POST / HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: \r\n\r\n"[..],
                &b"POST / HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: ,\r\n\r\n"[..],
            ] {
                let (resp, out) = exchange(raw, &cfg).await;
                assert!(resp.starts_with("HTTP/1.1 400 Bad Request\r\n"), "got {resp:?}");
                assert!(matches!(out, Err(ServeError::BadRequest(_))));
            }

            // HTTP-06: Response::encode strips Content-Length and hop-by-hop headers,
            // computes Content-Length strictly from body.len(), and omits on 1xx/204.
            let mut r = Response::with_body(StatusCode::OK, "text/plain", b"hello".to_vec());
            r.headers.set("Content-Length", "9999");
            r.headers.set("Transfer-Encoding", "chunked");
            r.headers.set("Keep-Alive", "timeout=5");
            r.headers.set("TE", "trailers");
            r.headers.set("Trailer", "X-Sig");
            r.headers.set("Proxy-Connection", "keep-alive");
            let wire = String::from_utf8(r.encode(false, true)).unwrap();
            assert_eq!(wire.matches("Content-Length:").count(), 1);
            assert!(wire.contains("Content-Length: 5\r\n"));
            assert!(!wire.contains("Transfer-Encoding"));
            assert!(!wire.contains("Keep-Alive"));
            assert!(!wire.contains("TE:"));
            assert!(!wire.contains("Trailer:"));
            assert!(!wire.contains("Proxy-Connection"));
            assert!(wire.ends_with("\r\n\r\nhello"));

            let mut r204 =
                Response::with_body(StatusCode::NO_CONTENT, "text/plain", b"nope".to_vec());
            r204.headers.set("Content-Length", "4");
            let wire204 = String::from_utf8(r204.encode(false, true)).unwrap();
            assert!(!wire204.contains("Content-Length:"));
            assert!(wire204.ends_with("\r\n\r\n"));

            // HTTP-07: Returning 101 when `req.wants_tls_upgrade` is false MUST NOT trigger
            // RFC 2817 UpgradeTls handoff or inject `Upgrade: TLS/1.2`.
            let (mut cli_upg, mut srv_upg) = duplex(4096);
            let cfg_upg = cfg.clone();
            let h_upg = tokio::spawn(async move {
                serve_connection_with_config(&mut srv_upg, &cfg_upg, |req| {
                    assert!(!req.wants_tls_upgrade);
                    Response::status(StatusCode::SWITCHING_PROTOCOLS)
                })
                .await
            });
            cli_upg
                .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .await
                .unwrap();
            cli_upg.shutdown().await.unwrap();
            let mut raw_upg = Vec::new();
            cli_upg.read_to_end(&mut raw_upg).await.unwrap();
            assert_eq!(h_upg.await.unwrap().unwrap(), ConnectionOutcome::Closed);
            let text_upg = String::from_utf8_lossy(&raw_upg);
            assert!(!text_upg.contains("Upgrade: TLS/1.2"));
            assert!(text_upg.contains("Connection: close\r\n"));
        });
    }

    #[test]
    fn auth03_cs04_credential_zeroization_in_headers_and_readbuf() {
        // 1. Headers::Debug redacts Authorization / Proxy-Authorization, keeps other headers.
        let mut h = Headers::new();
        h.set("Host", "localhost");
        h.set("Authorization", "Basic dXNlcjpzM2NyM3Q=");
        h.set("Proxy-Authorization", "Basic cHJveHk6cGFzcw==");
        let dbg = format!("{h:?}");
        assert!(dbg.contains("localhost"));
        assert!(!dbg.contains("dXNlcjpzM2NyM3Q="));
        assert!(!dbg.contains("cHJveHk6cGFzcw=="));
        assert!(dbg.contains("<redacted>"));

        // 2. Overwrite, zeroize_sensitive, remove, and drop paths all work cleanly.
        h.set("Authorization", "Basic bmV3OnBhc3M=");
        assert_eq!(h.get("authorization"), Some("Basic bmV3OnBhc3M="));
        h.zeroize_sensitive();
        assert_eq!(h.get("authorization"), Some(""));
        assert_eq!(h.get("proxy-authorization"), Some(""));
        h.set("Authorization", "Basic dG9yZW1vdmU=");
        h.remove("authorization");
        assert!(!h.contains("authorization"));

        // 3. ReadBuf zeroizes scratch on extend, old buffer on realloc, consumed bytes on
        //    consume, and vacated tail on compact.
        let mut rb = ReadBuf::with_capacity(8);
        rb.scratch[..12].copy_from_slice(b"Basic secret");
        rb.extend_from_scratch(12);
        assert!(rb.scratch[..12].iter().all(|&b| b == 0));
        assert_eq!(rb.as_slice(), b"Basic secret");
        rb.consume(6);
        assert!(rb.data[..6].iter().all(|&b| b == 0));
        assert_eq!(rb.as_slice(), b"secret");
        rb.compact();
        assert_eq!(rb.as_slice(), b"secret");
        rb.consume(6);
        assert!(rb.is_empty());
        drop(rb);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn wave2_audit_regressions_bug03_04_05_48_49_50_crypto34_44_45() {
        // BUG-03: 304 Not Modified must never emit body bytes or synthesized Content-Length.
        let mut r304 = Response::with_body(
            StatusCode::NOT_MODIFIED,
            "text/plain",
            b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nevil".to_vec(),
        );
        r304.headers.set("Content-Length", "42");
        r304.headers.set("ETag", "\"abc\"");
        let wire304 = String::from_utf8(r304.encode(false, true)).unwrap();
        assert!(wire304.starts_with("HTTP/1.1 304 Not Modified\r\n"));
        assert!(wire304.contains("ETag: \"abc\"\r\n"));
        assert!(!wire304.contains("Content-Length:"));
        assert!(wire304.ends_with("\r\n\r\n"));

        // CRYPTO-44: Cookie & Set-Cookie redacted in Debug and zeroized on overwrite/remove/zeroize.
        let mut ch = Headers::new();
        ch.set("Cookie", "sid=supersecret");
        ch.set("Set-Cookie", "sid=newsecret; HttpOnly");
        let cdbg = format!("{ch:?}");
        assert!(!cdbg.contains("supersecret"));
        assert!(!cdbg.contains("newsecret"));
        assert!(cdbg.contains("<redacted>"));
        ch.zeroize_sensitive();
        assert_eq!(ch.get("cookie"), Some(""));
        assert_eq!(ch.get("set-cookie"), Some(""));

        // CRYPTO-34: random_u128_hex produces unique 32-char hex strings via sys::fill_random.
        let h1 = random_u128_hex().unwrap();
        let h2 = random_u128_hex().unwrap();
        assert_eq!(h1.len(), 32);
        assert_eq!(h2.len(), 32);
        assert_ne!(h1, h2);
        assert!(h1.bytes().all(|b| b.is_ascii_hexdigit()));

        // BUG-50 (header CTLs): reject 0x00..=0x1f except `\t`, and reject 0x7f DEL.
        assert!(is_valid_header_value("hello\tworld ~!"));
        for ctl in [0x00u8, 0x01, 0x08, 0x0a, 0x0b, 0x0c, 0x0d, 0x1f, 0x7f] {
            let s = format!("a{}b", ctl as char);
            assert!(
                !is_valid_header_value(&s),
                "CTL 0x{ctl:02x} must be rejected"
            );
        }

        // BUG-49: HostValidator rejects `*.`, leading/consecutive dots, port 0; canonicalizes IPv6.
        assert!(!validate_host("rebind.evil.com", None, &["*.".into()]));
        assert!(!validate_host("rebind.evil.com", None, &["*..".into()]));
        assert!(!validate_host(
            "..corp.example",
            None,
            &["*.corp.example".into()]
        ));
        assert!(!validate_host(
            ".corp.example",
            None,
            &["*.corp.example".into()]
        ));
        assert!(!validate_host(
            "a..corp.example",
            None,
            &["*.corp.example".into()]
        ));
        assert!(!validate_host("srv.example..", Some("srv.example"), &[]));
        assert!(!validate_host("localhost:0", None, &[]));
        assert!(!validate_host("[::1]:0", None, &[]));
        assert!(validate_host(
            "[2001:0db8::1]:631",
            Some("2001:db8::1"),
            &[]
        ));
        assert!(validate_host(
            "[2001:db8::1]",
            Some("[2001:0db8:0:0::1]"),
            &[]
        ));

        // CRYPTO-45: Dynamic TLS upgrade token helpers and opt-in HSTS.
        assert_eq!(tls_upgrade_token(false), TLS_UPGRADE_1_2);
        assert_eq!(tls_upgrade_token(true), TLS_UPGRADE_1_3);
        let r_hsts = Response::status(StatusCode::OK)
            .with_security_headers()
            .with_hsts(31_536_000, true);
        let wire_hsts = String::from_utf8(r_hsts.encode(false, true)).unwrap();
        assert!(wire_hsts
            .contains("Strict-Transport-Security: max-age=31536000; includeSubDomains\r\n"));
        let r_no_hsts = Response::status(StatusCode::OK).with_security_headers();
        assert!(!String::from_utf8(r_no_hsts.encode(false, true))
            .unwrap()
            .contains("Strict-Transport-Security"));
        let r_up13 = Response::upgrade_required_tls(tls_upgrade_token(true));
        assert_eq!(r_up13.headers.get("upgrade"), Some("TLS/1.3"));
        let r_sw13 = Response::switching_protocols_tls(tls_upgrade_token(true));
        assert_eq!(r_sw13.headers.get("upgrade"), Some("TLS/1.3"));

        block_on(async {
            let cfg = ServerConfig::default();
            let cfg_with_hv = ServerConfig {
                host_validator: Some(HostValidator::new(
                    Some("2001:db8::1".into()),
                    vec!["print.internal".into()],
                )),
                ..ServerConfig::default()
            };

            // BUG-04: HTTP/0.9 non-GET methods always rejected; missing Host on 1.0/0.9 rejected
            // when HostValidator is active.
            for raw in [
                &b"DELETE /printers/lp\r\n\r\n"[..],
                &b"POST /admin\r\n\r\n"[..],
                &b"PUT /x\r\n\r\n"[..],
            ] {
                let (resp, out) = exchange(raw, &cfg).await;
                assert!(resp.starts_with("HTTP/1.1 400 "), "got {resp:?}");
                assert!(out.is_err());
            }
            for raw in [
                &b"POST /admin HTTP/1.0\r\nContent-Type: application/ipp\r\nContent-Length: 2\r\n\r\nhi"[..],
                &b"GET /legacy\r\n\r\n"[..],
            ] {
                let (resp, out) = exchange(raw, &cfg_with_hv).await;
                assert!(
                    resp.starts_with("HTTP/1.1 400 "),
                    "missing Host must be 400 under HostValidator, got {resp:?}"
                );
                assert!(out.is_err());
            }

            // BUG-05: Transfer-Encoding: chunked rejected on HTTP/1.0.
            let (resp_te10, out_te10) = exchange(
                b"POST / HTTP/1.0\r\nConnection: keep-alive\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
                &cfg,
            )
            .await;
            assert!(resp_te10.starts_with("HTTP/1.1 400 "));
            assert!(out_te10.is_err());

            // BUG-48: Unknown Expect returns 417 BEFORE precheck; HTTP/1.0 never receives 100 Continue.
            for raw_expect in [
                &b"POST / HTTP/1.1\r\nHost: localhost\r\nExpect: bogus\r\nContent-Length: 2\r\n\r\nhi"[..],
                &b"POST / HTTP/1.1\r\nHost: localhost\r\nExpect: 100-continue\r\nExpect: bogus\r\nContent-Length: 2\r\n\r\nhi"[..],
                &b"GET / HTTP/1.1\r\nHost: localhost\r\nExpect: 100-continue, unknown\r\n\r\n"[..],
                &b"GET / HTTP/1.1\r\nHost: localhost\r\nExpect: \r\n\r\n"[..],
            ] {
                let (mut cli, mut srv) = duplex(4096);
                let c = cfg.clone();
                let h = tokio::spawn(async move {
                    serve_connection_with_precheck(
                        &mut srv,
                        &c,
                        |_req| async move {
                            panic!("precheck must not run when Expect is unsupported");
                        },
                        |_req, ()| async move { Response::status(StatusCode::OK) },
                    )
                    .await
                });
                cli.write_all(raw_expect).await.unwrap();
                cli.shutdown().await.unwrap();
                let mut resp = Vec::new();
                cli.read_to_end(&mut resp).await.unwrap();
                assert_eq!(h.await.unwrap().unwrap(), ConnectionOutcome::Closed);
                let text = String::from_utf8_lossy(&resp);
                assert!(
                    text.starts_with("HTTP/1.1 417 Expectation Failed\r\n"),
                    "expected 417, got {text:?}"
                );
                assert!(!text.contains("100 Continue"));
            }

            let (resp_exp10, out_exp10) = exchange(
                b"POST / HTTP/1.0\r\nExpect: 100-continue\r\nContent-Length: 5\r\n\r\nhello",
                &cfg,
            )
            .await;
            assert!(!resp_exp10.contains("100 Continue"));
            assert!(resp_exp10.starts_with("HTTP/1.1 200 OK\r\n"));
            assert!(resp_exp10.ends_with("hello"));
            assert_eq!(out_exp10.unwrap(), ConnectionOutcome::Closed);

            // BUG-49: Absolute-form URI authority cross-checked against Host.
            let (resp_abs_bad, out_abs_bad) = exchange(
                b"GET http://evil.attacker.com/admin HTTP/1.1\r\nHost: localhost\r\n\r\n",
                &cfg_with_hv,
            )
            .await;
            assert!(resp_abs_bad.starts_with("HTTP/1.1 400 "));
            assert!(out_abs_bad.is_err());

            let (resp_abs_port_bad, out_abs_port_bad) = exchange(
                b"GET http://localhost:631/admin HTTP/1.1\r\nHost: localhost\r\n\r\n",
                &cfg_with_hv,
            )
            .await;
            assert!(resp_abs_port_bad.starts_with("HTTP/1.1 400 "));
            assert!(out_abs_port_bad.is_err());

            let (resp_abs_ok, out_abs_ok) = exchange(
                b"GET https://[2001:0db8::1]:631/admin HTTP/1.1\r\nHost: [2001:db8::1]:631\r\nConnection: close\r\n\r\n",
                &cfg_with_hv,
            )
            .await;
            assert!(resp_abs_ok.starts_with("HTTP/1.1 200 OK\r\n"));
            assert_eq!(out_abs_ok.unwrap(), ConnectionOutcome::Closed);

            let (resp_abs_defport, out_abs_defport) = exchange(
                b"GET http://localhost:80/admin HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
                &cfg_with_hv,
            )
            .await;
            assert!(resp_abs_defport.starts_with("HTTP/1.1 200 OK\r\n"));
            assert_eq!(out_abs_defport.unwrap(), ConnectionOutcome::Closed);

            // BUG-50: Header CTLs, invalid chunked trailers, HTTP/1.0 / bogus Upgrade, OPTIONS * body -> 400.
            let (resp_ctl, out_ctl) = exchange(
                b"GET / HTTP/1.1\r\nHost: localhost\r\nX-Test: a\x0bb\r\n\r\n",
                &cfg,
            )
            .await;
            assert!(resp_ctl.starts_with("HTTP/1.1 400 "));
            assert!(out_ctl.is_err());

            for bad_trailer in [
                &b"POST / HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nnot-a-header\r\n\r\n"[..],
                &b"POST / HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n obs-fold: 1\r\n\r\n"[..],
                &b"POST / HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nBad Name: 1\r\n\r\n"[..],
                &b"POST / HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX-Ctl: a\x7fb\r\n\r\n"[..],
            ] {
                let (resp_tr, out_tr) = exchange(bad_trailer, &cfg).await;
                assert!(resp_tr.starts_with("HTTP/1.1 400 "), "got {resp_tr:?}");
                assert!(out_tr.is_err());
            }

            let upg10 =
                parse_request_head("OPTIONS * HTTP/1.0\r\nConnection: Upgrade\r\nUpgrade: TLS/1.2")
                    .unwrap();
            assert!(!upg10.wants_tls_upgrade);
            let upg_bogus = parse_request_head(
                "OPTIONS * HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: TLS/bogus",
            )
            .unwrap();
            assert!(!upg_bogus.wants_tls_upgrade);
            let upg_empty = parse_request_head(
                "OPTIONS * HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: TLS/",
            )
            .unwrap();
            assert!(!upg_empty.wants_tls_upgrade);

            let (resp_opt_body, out_opt_body) = exchange(
                b"OPTIONS * HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: TLS/1.2\r\nContent-Length: 5\r\n\r\nhello",
                &cfg,
            )
            .await;
            assert!(resp_opt_body.starts_with("HTTP/1.1 400 "));
            assert!(out_opt_body.is_err());

            // CRYPTO-45: Dynamic `Upgrade: TLS/1.3` negotiation when client requests TLS/1.3.
            let (mut cli13, mut srv13) = duplex(4096);
            let c13 = cfg.clone();
            let h13 = tokio::spawn(async move {
                serve_connection_with_config(&mut srv13, &c13, |req| {
                    assert!(req.wants_tls_upgrade);
                    assert_eq!(req.tls_upgrade_tokens(), vec!["TLS/1.3"]);
                    Response::status(StatusCode::SWITCHING_PROTOCOLS)
                })
                .await
            });
            cli13
                .write_all(
                    b"OPTIONS * HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: TLS/1.3\r\n\r\n",
                )
                .await
                .unwrap();
            let out13 = h13.await.unwrap().unwrap();
            assert!(matches!(out13, ConnectionOutcome::UpgradeTls { .. }));
            let mut buf13 = vec![0u8; 512];
            let n13 = cli13.read(&mut buf13).await.unwrap();
            let txt13 = String::from_utf8_lossy(&buf13[..n13]);
            assert!(txt13.contains("Upgrade: TLS/1.3\r\n"), "got {txt13:?}");

            // BUG-50: Fragmented exact MAX_HEADER_BLOCK split right before final `\n`
            // (`buf.len() == MAX_HEADER_BLOCK + 3`) succeeds instead of spurious 431.
            let prefix = b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nX-Pad: ";
            let pad_len = MAX_HEADER_BLOCK - prefix.len();
            let mut exact_hdr = Vec::with_capacity(MAX_HEADER_BLOCK + 4);
            exact_hdr.extend_from_slice(prefix);
            exact_hdr.resize(MAX_HEADER_BLOCK, b'a');
            assert_eq!(pad_len, MAX_HEADER_BLOCK - prefix.len());
            exact_hdr.extend_from_slice(b"\r\n\r\n");

            let (mut cli_frag, mut srv_frag) = duplex(64 * 1024);
            let c_frag = cfg.clone();
            let h_frag = tokio::spawn(async move {
                serve_connection_with_config(&mut srv_frag, &c_frag, |_| {
                    Response::status(StatusCode::OK)
                })
                .await
            });
            // Send MAX_HEADER_BLOCK + 3 bytes (missing only the final `\n`).
            cli_frag
                .write_all(&exact_hdr[..MAX_HEADER_BLOCK + 3])
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(15)).await;
            cli_frag
                .write_all(&exact_hdr[MAX_HEADER_BLOCK + 3..])
                .await
                .unwrap();
            cli_frag.shutdown().await.unwrap();
            let mut resp_frag = Vec::new();
            cli_frag.read_to_end(&mut resp_frag).await.unwrap();
            assert_eq!(h_frag.await.unwrap().unwrap(), ConnectionOutcome::Closed);
            assert!(
                String::from_utf8_lossy(&resp_frag).starts_with("HTTP/1.1 200 OK\r\n"),
                "exact MAX_HEADER_BLOCK fragmented at +3 must succeed"
            );
        });
    }
}
