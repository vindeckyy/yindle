//! HTTP response emission — status line, headers, body, and security headers.

use crate::headers::{is_valid_header_name, is_valid_header_value};
use crate::Headers;

/// Status codes `cupsd` emits (upstream `HTTP_STATUS_*`);
/// `.0` covers the wire value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StatusCode(pub u16);

impl StatusCode {
    /// `100 Continue`.
    pub const CONTINUE: Self = Self(100);
    /// `101 Switching Protocols` — RFC 2817 TLS upgrade ack.
    pub const SWITCHING_PROTOCOLS: Self = Self(101);
    /// `200 OK`.
    pub const OK: Self = Self(200);
    /// `201 Created`.
    pub const CREATED: Self = Self(201);
    /// `204 No Content`.
    pub const NO_CONTENT: Self = Self(204);
    /// `206 Partial Content` — `Range:` on static files.
    pub const PARTIAL_CONTENT: Self = Self(206);
    /// `304 Not Modified`.
    pub const NOT_MODIFIED: Self = Self(304);
    /// `400 Bad Request`.
    pub const BAD_REQUEST: Self = Self(400);
    /// `401 Unauthorized` — HTTP-level auth challenge.
    pub const UNAUTHORIZED: Self = Self(401);
    /// `403 Forbidden`.
    pub const FORBIDDEN: Self = Self(403);
    /// `404 Not Found`.
    pub const NOT_FOUND: Self = Self(404);
    /// `405 Method Not Allowed`.
    pub const METHOD_NOT_ALLOWED: Self = Self(405);
    /// `408 Request Timeout`.
    pub const REQUEST_TIMEOUT: Self = Self(408);
    /// `413 Content Too Large` (upstream `HTTP_STATUS_REQUEST_TOO_LARGE`).
    pub const TOO_LARGE: Self = Self(413);
    /// `417 Expectation Failed`.
    pub const EXPECTATION_FAILED: Self = Self(417);
    /// `426 Upgrade Required`.
    pub const UPGRADE_REQUIRED: Self = Self(426);
    /// `429 Too Many Requests`.
    pub const TOO_MANY_REQUESTS: Self = Self(429);
    /// `431 Request Header Fields Too Large`.
    pub const HEADER_FIELDS_TOO_LARGE: Self = Self(431);
    /// `500 Internal Server Error`.
    pub const INTERNAL: Self = Self(500);
    /// `501 Not Implemented`.
    pub const NOT_IMPLEMENTED: Self = Self(501);
    /// `505 HTTP Version Not Supported`.
    pub const VERSION_NOT_SUPPORTED: Self = Self(505);
}

/// Reason phrase — upstream `httpStatus()` table, the subset `cupsd`
/// emits (plus generic `"Status NNN"` fallback which upstream does too).
#[must_use]
pub fn reason_phrase(code: u16) -> String {
    match code {
        100 => "Continue",
        101 => "Switching Protocols",
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        206 => "Partial Content",
        301 => "Moved Permanently",
        302 => "Found",
        303 => "See Other",
        304 => "Not Modified",
        307 => "Temporary Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        411 => "Length Required",
        413 => "Request Entity Too Large",
        414 => "URI Too Long",
        417 => "Expectation Failed",
        426 => "Upgrade Required",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        505 => "HTTP Version Not Supported",
        n => return format!("Status {n}"),
    }
    .to_string()
}

/// An HTTP response: status + headers + optional body.
#[derive(Debug)]
pub struct Response {
    /// Status code.
    pub status: StatusCode,
    /// Response headers (`Content-Length` is always computed from `body.len()`
    /// at emission; handler-supplied `Content-Length` and hop-by-hop framing
    /// headers such as `Transfer-Encoding` are stripped).
    pub headers: Headers,
    /// Body bytes (empty for HEAD/304/1xx).
    pub body: Vec<u8>,
}

impl Response {
    /// Bare status response (no body).
    #[must_use]
    pub fn status(status: StatusCode) -> Self {
        Self {
            status,
            headers: Headers::new(),
            body: Vec::new(),
        }
    }

    /// Body-carrying response.
    #[must_use]
    pub fn with_body(status: StatusCode, content_type: &str, body: Vec<u8>) -> Self {
        let mut r = Self::status(status);
        r.headers.set("Content-Type", content_type);
        r.body = body;
        r
    }

    /// IPP response — `application/ipp`.
    #[must_use]
    pub fn ipp(status: StatusCode, body: Vec<u8>) -> Self {
        Self::with_body(status, "application/ipp", body)
    }

    /// Attach standard security headers (`X-Content-Type-Options`,
    /// `X-Frame-Options`, `Referrer-Policy`, `Content-Security-Policy`).
    #[must_use]
    pub fn with_security_headers(mut self) -> Self {
        self.apply_security_headers();
        self
    }

    /// Mutably attach standard security headers to this response.
    pub fn apply_security_headers(&mut self) {
        self.headers.apply_security_headers();
    }

    /// Attach opt-in `Strict-Transport-Security` (HSTS) for CA-signed HTTPS
    /// deployments (`CRYPTO-45`).
    #[must_use]
    pub fn with_hsts(mut self, max_age_secs: u64, include_subdomains: bool) -> Self {
        self.apply_hsts(max_age_secs, include_subdomains);
        self
    }

    /// Mutably attach opt-in `Strict-Transport-Security` (HSTS) (`CRYPTO-45`).
    pub fn apply_hsts(&mut self, max_age_secs: u64, include_subdomains: bool) {
        self.headers.apply_hsts(max_age_secs, include_subdomains);
    }

    /// Build a `101 Switching Protocols` RFC 2817 TLS upgrade acknowledgement
    /// advertising the given TLS protocol token (e.g. `"TLS/1.2"` or `"TLS/1.3"`,
    /// `CRYPTO-45`).
    #[must_use]
    pub fn switching_protocols_tls(upgrade_token: &str) -> Self {
        let mut r = Self::status(StatusCode::SWITCHING_PROTOCOLS);
        r.headers.set("Connection", "Upgrade");
        r.headers.set("Upgrade", upgrade_token);
        r
    }

    /// Build a `426 Upgrade Required` response advertising the given TLS protocol
    /// token (e.g. `"TLS/1.2"` or `"TLS/1.3"`, `CRYPTO-45`).
    #[must_use]
    pub fn upgrade_required_tls(upgrade_token: &str) -> Self {
        let mut r = Self::status(StatusCode::UPGRADE_REQUIRED);
        r.headers.set("Connection", "Upgrade");
        r.headers.set("Upgrade", upgrade_token);
        r
    }

    /// Serialize onto the wire. `keep_alive` determines `Connection:`
    /// emission (upstream only sends `Connection: close` when closing
    /// — HTTP/1.1 clients assume persistence).
    ///
    /// Always computes `Content-Length` strictly from `self.body.len()` (omitted
    /// on 1xx informational, 204 No Content, and 304 Not Modified responses per
    /// RFC 9112 §6.3) and strips handler-supplied `Content-Length` and hop-by-hop
    /// framing headers (`Transfer-Encoding`, `Keep-Alive`, `TE`, `Trailer`,
    /// `Proxy-Connection`) to prevent HTTP response smuggling/splitting.
    ///
    /// Defense-in-depth: skips any header whose name or value contains disallowed CTLs.
    #[must_use]
    pub fn encode(&self, head_only: bool, keep_alive: bool) -> Vec<u8> {
        let mut out = Vec::with_capacity(256 + self.body.len());
        out.extend_from_slice(
            format!(
                "HTTP/1.1 {} {}\r\n",
                self.status.0,
                reason_phrase(self.status.0)
            )
            .as_bytes(),
        );
        let mut saw_conn = false;
        for (n, v) in self.headers.iter() {
            if !is_valid_header_name(n) || !is_valid_header_value(v) {
                continue;
            }
            if is_stripped_response_header(n) {
                continue;
            }
            if n.eq_ignore_ascii_case("connection") {
                saw_conn = true;
            }
            out.extend_from_slice(n.as_bytes());
            out.extend_from_slice(b": ");
            out.extend_from_slice(v.as_bytes());
            out.extend_from_slice(b"\r\n");
        }
        // RFC 9112 §6.3 Rule 1 (`BUG-03`): omit synthesized Content-Length and
        // message body on 1xx informational, 204 No Content, and 304 Not Modified.
        let no_body_status = (100..200).contains(&self.status.0)
            || self.status == StatusCode::NO_CONTENT
            || self.status == StatusCode::NOT_MODIFIED;
        if !no_body_status {
            out.extend_from_slice(format!("Content-Length: {}\r\n", self.body.len()).as_bytes());
        }
        if !saw_conn && !keep_alive {
            out.extend_from_slice(b"Connection: close\r\n");
        }
        out.extend_from_slice(b"\r\n");
        if !head_only && !no_body_status {
            out.extend_from_slice(&self.body);
        }
        out
    }
}

/// Hop-by-hop / framing headers stripped from handler-supplied response headers
/// so `Response::encode` is the sole authority over wire framing (HTTP-06).
///
/// Preserves `Connection` and `Upgrade` because handlers legitimately emit
/// `Connection: close` and RFC 2817 `Connection: Upgrade` / `Upgrade: TLS/1.2`.
fn is_stripped_response_header(name: &str) -> bool {
    name.eq_ignore_ascii_case("content-length")
        || name.eq_ignore_ascii_case("transfer-encoding")
        || name.eq_ignore_ascii_case("keep-alive")
        || name.eq_ignore_ascii_case("te")
        || name.eq_ignore_ascii_case("trailer")
        || name.eq_ignore_ascii_case("proxy-connection")
}
