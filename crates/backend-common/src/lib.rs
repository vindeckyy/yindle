//! Shared CUPS backend framework — the argv/env/exit contract every backend
//! honors (`cups/backend.h`, `backend/*.c`), plus shared security helpers for
//! discovery sanitization, URI credential redaction, SSRF enforcement, and
//! safe `/dev/` character-device opening.
//!
//! A backend is run two ways:
//!  * `scheme` (`argv.len() <= 1`) — *device discovery*: print one
//!    `class uri "make-model" "info" ["device-id"]` line per found device, exit 0.
//!  * `scheme job-id user title copies options [file]` (`argv.len() == 6 || argv.len() == 7`)
//!    — print the job from stdin (or `file`) to `DEVICE_URI`, exit a `CUPS_BACKEND_*` code.
//!  * Any other argument count (`2..=5` or `> 7`) fails closed with `CUPS_BACKEND_FAILED`.

use std::env;
use std::fmt;
use std::fs::File;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::path::{Component, Path};
use std::time::Duration;

/// `CUPS_BACKEND_*` exit codes (`cups/backend.h`).
pub mod code {
    /// Job completed successfully.
    pub const OK: i32 = 0;
    /// Job failed; apply error-policy.
    pub const FAILED: i32 = 1;
    /// Authentication required.
    pub const AUTH_REQUIRED: i32 = 2;
    /// Hold the job.
    pub const HOLD: i32 = 3;
    /// Stop the queue.
    pub const STOP: i32 = 4;
    /// Cancel the job.
    pub const CANCEL: i32 = 5;
    /// Retry later.
    pub const RETRY: i32 = 6;
    /// Retry immediately.
    pub const RETRY_CURRENT: i32 = 7;
}

/// Platform-accurate `O_NOFOLLOW` flag for `OpenOptionsExt::custom_flags`.
#[cfg(unix)]
pub const O_NOFOLLOW: i32 = libc::O_NOFOLLOW;

/// Platform-accurate `O_NOCTTY` flag for `OpenOptionsExt::custom_flags`.
#[cfg(unix)]
pub const O_NOCTTY: i32 = libc::O_NOCTTY;

/// Parsed backend invocation.
#[derive(Clone, PartialEq, Eq)]
pub struct Invocation {
    /// `argv[1]` job id (0 in discovery).
    pub job_id: i32,
    /// `argv[2]` user.
    pub user: String,
    /// `argv[3]` job title.
    pub title: String,
    /// `argv[4]` copies.
    pub copies: i32,
    /// `argv[5]` options string.
    pub options: String,
    /// `argv[6]` document path, if supplied (else read stdin).
    pub file: Option<String>,
    /// `DEVICE_URI` env var.
    pub device_uri: String,
}

impl fmt::Debug for Invocation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Invocation")
            .field("job_id", &self.job_id)
            .field("user", &self.user)
            .field("title", &self.title)
            .field("copies", &self.copies)
            .field("options", &self.options)
            .field("file", &self.file)
            .field("device_uri", &redact_uri(&self.device_uri))
            .finish()
    }
}

impl Drop for Invocation {
    fn drop(&mut self) {
        #[cfg(unix)]
        sys::zeroize_string(&mut self.device_uri);
    }
}

/// Three-way backend invocation mode (`backend(7)`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mode {
    /// Device discovery (`argv.len() <= 1`).
    Discover,
    /// Print job (`argv.len() == 6 || argv.len() == 7`).
    Print(Invocation),
    /// Invalid argument count (`2..=5` or `> 7`).
    InvalidArgs(usize),
}

/// Parse argv+env into a three-way [`Mode`].
#[must_use]
pub fn parse_mode<I: Iterator<Item = String>>(argv: I) -> Mode {
    parse_mode_with_uri(argv, env::var("DEVICE_URI").unwrap_or_default())
}

/// Parse argv with an explicit `device_uri` into a three-way [`Mode`] (test-friendly).
#[must_use]
pub fn parse_mode_with_uri<I: Iterator<Item = String>>(argv: I, mut device_uri: String) -> Mode {
    let a: Vec<String> = argv.collect();
    match a.len() {
        0 | 1 => {
            #[cfg(unix)]
            sys::zeroize_string(&mut device_uri);
            Mode::Discover
        }
        6 | 7 => Mode::Print(Invocation {
            job_id: a[1].parse().unwrap_or(0),
            user: a[2].clone(),
            title: a[3].clone(),
            copies: a[4].parse().unwrap_or(1),
            options: a[5].clone(),
            file: a.get(6).cloned(),
            device_uri,
        }),
        n => {
            #[cfg(unix)]
            sys::zeroize_string(&mut device_uri);
            Mode::InvalidArgs(n)
        }
    }
}

/// Parse argv+env for a print invocation; `None` if run in discovery mode or
/// given an invalid argument count. Prefer [`parse_mode`] to distinguish
/// discovery from invalid arguments.
#[must_use]
pub fn parse<I: Iterator<Item = String>>(argv: I) -> Option<Invocation> {
    parse_with_uri(argv, env::var("DEVICE_URI").unwrap_or_default())
}

/// Parse argv with an explicit `device_uri` (test-friendly variant of [`parse`]).
#[must_use]
pub fn parse_with_uri<I: Iterator<Item = String>>(
    argv: I,
    device_uri: String,
) -> Option<Invocation> {
    match parse_mode_with_uri(argv, device_uri) {
        Mode::Print(inv) => Some(inv),
        Mode::Discover | Mode::InvalidArgs(_) => None,
    }
}

/// Open the job document as a reader — `argv[6]` file or stdin.
pub fn document(inv: &Invocation) -> io::Result<Box<dyn Read + Send>> {
    match &inv.file {
        Some(f) => Ok(Box::new(File::open(f)?)),
        None => Ok(Box::new(io::stdin())),
    }
}

/// Sanitize a quoted discovery field (`make-model`, `info`, `device-id`).
///
/// Strips `"` and control characters (replacing `\r`, `\n`, `\t` with spaces)
/// so untrusted mDNS/SNMP/USB responders cannot break out of quotes or inject
/// synthetic discovery lines.
#[must_use]
pub fn sanitize_field(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => {}
            '\r' | '\n' | '\t' => out.push(' '),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out.trim().to_string()
}

/// Sanitize an unquoted discovery token (`class`, `uri`).
///
/// Strips quotes, whitespace, and all control characters so a token cannot
/// split into extra fields or inject new lines.
#[must_use]
pub fn sanitize_token(s: &str) -> String {
    s.chars()
        .filter(|&c| c != '"' && !c.is_control() && !c.is_whitespace())
        .collect()
}

/// Format one sanitized discovery line (`class uri "make-model" "info" ["device-id"]`).
/// Returns `None` if `class_` or `uri` is empty after sanitization.
#[must_use]
pub fn format_report(
    class_: &str,
    uri: &str,
    make_model: &str,
    info: &str,
    device_id: Option<&str>,
) -> Option<String> {
    let class_ = sanitize_token(class_);
    let uri = sanitize_token(uri);
    if class_.is_empty() || uri.is_empty() {
        return None;
    }
    let make_model = sanitize_field(make_model);
    let info = sanitize_field(info);
    let mut line = format!("{class_} {uri} \"{make_model}\" \"{info}\"");
    if let Some(id) = device_id {
        let id = sanitize_field(id);
        line.push_str(" \"");
        line.push_str(&id);
        line.push('"');
    }
    Some(line)
}

/// Write one sanitized discovery line to `out`.
pub fn report_to(
    out: &mut impl Write,
    class_: &str,
    uri: &str,
    make_model: &str,
    info: &str,
    device_id: Option<&str>,
) -> io::Result<()> {
    if let Some(line) = format_report(class_, uri, make_model, info, device_id) {
        writeln!(out, "{line}")?;
    }
    Ok(())
}

/// Emit one sanitized discovery line (`class uri "make-model" "info" ["device-id"]`)
/// to stdout.
pub fn report(class_: &str, uri: &str, make_model: &str, info: &str, device_id: Option<&str>) {
    let mut out = io::stdout().lock();
    let _ = report_to(&mut out, class_, uri, make_model, info, device_id);
}

/// Redact credentials from a URI before logging or displaying it.
///
/// Redacts authority `user[:pass]@` userinfo (including malformed userinfo with
/// unescaped `/`, `?`, or `#`), `scheme:` URIs without `//`, credential-like
/// query/fragment parameters (`password`, `passwd`, `pwd`, `secret`, `token`,
/// `auth`, `api_key`, `apikey`, etc.), and falls back conservatively on
/// unparseable URIs while leaving clean paths/queries with `@` intact.
#[must_use]
pub fn redact_uri(uri: &str) -> String {
    if uri.is_empty() {
        return String::new();
    }
    if uri
        .bytes()
        .any(|b| b < 0x20 || b == 0x7f || b.is_ascii_whitespace())
    {
        return redact_unparseable_with_scheme(uri);
    }

    if let Some(rest) = uri.strip_prefix("//") {
        return redact_authority("//", rest);
    }

    let Some((scheme_raw, after_colon)) = uri.split_once(':') else {
        return redact_schemeless(uri);
    };
    if !is_valid_uri_scheme(scheme_raw) {
        if parse_host_port(uri, 631).is_some() {
            return uri.to_string();
        }
        return "<redacted>".to_string();
    }

    if let Some(rest) = after_colon.strip_prefix("//") {
        redact_authority(&format!("{scheme_raw}://"), rest)
    } else {
        redact_schemed_no_slashes(scheme_raw, after_colon, uri)
    }
}

fn is_valid_uri_scheme(scheme: &str) -> bool {
    let bytes = scheme.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 64
        && bytes[0].is_ascii_alphabetic()
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

fn is_known_uri_scheme(scheme: &str) -> bool {
    matches!(
        scheme.to_ascii_lowercase().as_str(),
        "ipp"
            | "ipps"
            | "http"
            | "https"
            | "lpd"
            | "socket"
            | "smb"
            | "dnssd"
            | "usb"
            | "serial"
            | "parallel"
            | "file"
            | "ftp"
            | "mailto"
            | "ldap"
            | "ldaps"
    )
}

fn redact_unparseable_with_scheme(uri: &str) -> String {
    if let Some((scheme, after)) = uri.split_once(':') {
        if is_valid_uri_scheme(scheme) && !scheme.bytes().any(|b| b.is_ascii_whitespace()) {
            if after.starts_with("//") {
                return format!("{scheme}://<redacted>");
            }
            if is_known_uri_scheme(scheme)
                || scheme.eq_ignore_ascii_case("urn")
                || scheme.eq_ignore_ascii_case("geo")
            {
                return format!("{scheme}:<redacted>");
            }
        }
    }
    "<redacted>".to_string()
}

fn redact_schemeless(uri: &str) -> String {
    if uri.starts_with('/') {
        return redact_tail(uri);
    }
    if uri.starts_with('?') || uri.starts_with('#') {
        return if has_kv_eq(uri) {
            redact_tail(uri)
        } else {
            "<redacted>".to_string()
        };
    }
    let delim_end = uri.find(['/', '?', '#']).unwrap_or(uri.len());
    if let Some(at) = uri[..delim_end].rfind('@') {
        let hp = &uri[at + 1..delim_end];
        if parse_host_port(hp, 631).is_some() {
            return format!("***@{}", redact_tail(&uri[at + 1..]));
        }
        return "<redacted>".to_string();
    }
    if has_kv_eq(uri) {
        return redact_kv_query(uri);
    }
    uri.to_string()
}

fn redact_authority(prefix: &str, rest: &str) -> String {
    let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let cand_auth = &rest[..auth_end];
    let tail = &rest[auth_end..];

    if let Some((_, hp)) = cand_auth.rsplit_once('@') {
        if parse_host_port(hp, 631).is_some() {
            if let Some(later_at) = find_tail_userinfo_at(rest, auth_end) {
                return format!("{prefix}***@{}", redact_tail(&rest[later_at + 1..]));
            }
            return format!("{prefix}***@{hp}{}", redact_tail(tail));
        }
        if let Some(at) = find_any_valid_at(rest) {
            return format!("{prefix}***@{}", redact_tail(&rest[at + 1..]));
        }
        return format!("{prefix}<redacted>");
    }

    if cand_auth.is_empty() {
        if tail.starts_with('/') {
            if let Some(at) = find_path_colon_at(rest) {
                let after_at = &rest[at + 1..];
                let hp_cand = after_at.split(['/', '?', '#']).next().unwrap_or("");
                if parse_host_port(hp_cand, 631).is_some() {
                    return format!("{prefix}***@{}", redact_tail(after_at));
                }
                return format!("{prefix}<redacted>");
            }
            return format!("{prefix}{}", redact_tail(tail));
        }
        if tail.is_empty() {
            return prefix.to_string();
        }
        if let Some(at) = find_tail_userinfo_at(rest, auth_end) {
            return format!("{prefix}***@{}", redact_tail(&rest[at + 1..]));
        }
        if has_kv_eq(tail) {
            return format!("{prefix}{}", redact_tail(tail));
        }
        return format!("{prefix}<redacted>");
    }

    if parse_host_port(cand_auth, 631).is_none() {
        if let Some(at) = find_any_valid_at(rest) {
            return format!("{prefix}***@{}", redact_tail(&rest[at + 1..]));
        }
        return format!("{prefix}<redacted>");
    }

    if let Some(at) = find_tail_userinfo_at(rest, auth_end) {
        return format!("{prefix}***@{}", redact_tail(&rest[at + 1..]));
    }
    format!("{prefix}{cand_auth}{}", redact_tail(tail))
}

fn redact_schemed_no_slashes(scheme: &str, rest: &str, full: &str) -> String {
    if rest.is_empty() {
        return if is_known_uri_scheme(scheme) {
            format!("{scheme}:")
        } else {
            "<redacted>".to_string()
        };
    }

    if rest.starts_with('/') {
        if let Some(at) = find_path_colon_at(rest) {
            let after_at = &rest[at + 1..];
            let hp_cand = after_at.split(['/', '?', '#']).next().unwrap_or("");
            if parse_host_port(hp_cand, 631).is_some() {
                return format!("{scheme}:/***@{}", redact_tail(after_at));
            }
            return format!("{scheme}:<redacted>");
        }
        return format!("{scheme}:{}", redact_tail(rest));
    }

    if rest.contains('@') {
        let first_delim = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let prefix = &rest[..first_delim];
        if let Some((userinfo, hp)) = prefix.rsplit_once('@') {
            if parse_host_port(hp, 631).is_some() {
                let at = userinfo.len();
                let after_at = &rest[at + 1..];
                if userinfo.contains(':') || is_known_uri_scheme(scheme) {
                    return format!("{scheme}:***@{}", redact_tail(after_at));
                }
                return format!("***@{}", redact_tail(after_at));
            }
        }
        if let Some(at) = find_any_valid_at(rest) {
            let after_at = &rest[at + 1..];
            if rest[..at].contains(':') || is_known_uri_scheme(scheme) {
                return format!("{scheme}:***@{}", redact_tail(after_at));
            }
            return format!("***@{}", redact_tail(after_at));
        }
        return if is_known_uri_scheme(scheme) {
            format!("{scheme}:<redacted>")
        } else {
            "<redacted>".to_string()
        };
    }

    // Bare `host:port` (e.g. `localhost:631`) with no path/query/userinfo.
    if !rest.contains(['/', '?', '#', ':']) && parse_nonzero_port(rest).is_some() {
        return full.to_string();
    }

    if scheme.eq_ignore_ascii_case("urn") || scheme.eq_ignore_ascii_case("geo") {
        return format!("{scheme}:{}", redact_tail(rest));
    }
    if scheme.eq_ignore_ascii_case("file")
        && !rest.split(['?', '#']).next().unwrap_or("").contains(':')
    {
        return format!("{scheme}:{}", redact_tail(rest));
    }

    if is_known_uri_scheme(scheme) {
        format!("{scheme}:<redacted>")
    } else {
        "<redacted>".to_string()
    }
}

fn find_path_colon_at(rest: &str) -> Option<usize> {
    let path_end = rest.find(['?', '#']).unwrap_or(rest.len());
    let path = &rest[..path_end];
    let at = path.rfind('@')?;
    path[..at].contains(':').then_some(at)
}

fn find_any_valid_at(rest: &str) -> Option<usize> {
    for (at, _) in rest.rmatch_indices('@') {
        let before = &rest[..at];
        let after = &rest[at + 1..];
        let hp_cand = after.split(['/', '?', '#']).next().unwrap_or("");
        if parse_host_port(hp_cand, 631).is_none() {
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

fn find_tail_userinfo_at(rest: &str, auth_end: usize) -> Option<usize> {
    let cand_auth = &rest[..auth_end];
    for (at, _) in rest.rmatch_indices('@') {
        if at <= auth_end {
            break;
        }
        let between = &rest[auth_end..at];
        let after = &rest[at + 1..];
        let hp_cand = after.split(['/', '?', '#']).next().unwrap_or("");
        if parse_host_port(hp_cand, 631).is_none() {
            continue;
        }
        let after_before_qf = after.split(['?', '#']).next().unwrap_or("");
        let has_slash_after = after_before_qf.contains('/');
        let suspicious = if let Some(hash_idx) = between.find('#') {
            has_slash_after || between[hash_idx + 1..].contains(':')
        } else if let Some(q_idx) = between.find('?') {
            let in_q = &between[q_idx + 1..];
            !in_q.contains('=') && (between.contains(':') || has_slash_after)
        } else {
            between.contains(':') || has_slash_after
        };
        if suspicious {
            let _ = cand_auth;
            return Some(at);
        }
    }
    None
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
                out.push_str(&redact_kv_query(query));
                out.push('#');
                out.push_str(&redact_fragment(frag));
            }
            None => out.push_str(&redact_kv_query(after_q)),
        }
    } else if let Some(frag) = suffix.strip_prefix('#') {
        out.push('#');
        out.push_str(&redact_fragment(frag));
    }
    out
}

fn redact_fragment(frag: &str) -> String {
    if has_kv_eq(frag) {
        redact_kv_query(frag)
    } else {
        frag.to_string()
    }
}

fn redact_kv_query(query: &str) -> String {
    if query.is_empty() {
        return String::new();
    }
    let mut out = String::with_capacity(query.len());
    for (idx, part) in query.split('&').enumerate() {
        if idx > 0 {
            out.push('&');
        }
        redact_amp_segment(part, &mut out);
    }
    out
}

fn eq_token_len_at(bytes: &[u8], i: usize) -> Option<usize> {
    if bytes[i] == b'=' {
        Some(1)
    } else if bytes[i] == b'%'
        && i + 2 < bytes.len()
        && bytes[i + 1] == b'3'
        && matches!(bytes[i + 2], b'd' | b'D')
    {
        Some(3)
    } else {
        None
    }
}

fn find_kv_eq(s: &str) -> Option<(usize, usize)> {
    let bytes = s.as_bytes();
    for i in 0..bytes.len() {
        if let Some(len) = eq_token_len_at(bytes, i) {
            return Some((i, len));
        }
    }
    None
}

fn has_kv_eq(s: &str) -> bool {
    find_kv_eq(s).is_some()
}

fn sub_delim_len_at(bytes: &[u8], i: usize, allow_plus: bool) -> Option<usize> {
    match bytes[i] {
        b';' => Some(1),
        b'+' if allow_plus => Some(1),
        b'%' if i + 2 < bytes.len() => {
            let (h, l) = (bytes[i + 1], bytes[i + 2]);
            let is_plus = h == b'2' && matches!(l, b'b' | b'B');
            let is_other_delim = (h == b'2' && matches!(l, b'6' | b'3'))
                || (h == b'3' && matches!(l, b'b' | b'B' | b'f' | b'F'));
            (is_other_delim || (allow_plus && is_plus)).then_some(3)
        }
        _ => None,
    }
}

fn rfind_sub_delim(s: &str) -> Option<(usize, usize)> {
    let bytes = s.as_bytes();
    let mut last = None;
    let mut i = 0;
    while i < bytes.len() {
        if let Some(len) = sub_delim_len_at(bytes, i, true) {
            last = Some((i, len));
            i += len;
        } else {
            i += 1;
        }
    }
    last
}

fn first_sub_delim_offset(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    (0..bytes.len()).find(|&i| sub_delim_len_at(bytes, i, true).is_some())
}

fn is_valid_param_key(key: &str) -> bool {
    !key.is_empty()
        && key.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'%' | b'[' | b']')
        })
}

fn find_next_kv_delim(s: &str, in_sensitive_value: bool) -> Option<(usize, usize)> {
    let allow_plus = !in_sensitive_value;
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if let Some(dlen) = sub_delim_len_at(bytes, i, allow_plus) {
            let rest = &s[i + dlen..];
            if let Some((eq_pos, eq_len)) = find_kv_eq(rest) {
                let next_key = &rest[..eq_pos];
                let next_val = &rest[eq_pos + eq_len..];
                if !is_valid_param_key(next_key) {
                    i += dlen;
                    continue;
                }
                if in_sensitive_value {
                    let val_end = first_sub_delim_offset(next_val).unwrap_or(next_val.len());
                    let val_head = &next_val[..val_end];
                    if val_head.is_empty() || has_kv_eq(val_head) {
                        i += dlen;
                        continue;
                    }
                }
                return Some((i, dlen));
            }
            i += dlen;
        } else {
            i += 1;
        }
    }
    None
}

fn redact_amp_segment(seg: &str, out: &mut String) {
    let mut pos = 0;
    while pos < seg.len() {
        let rem = &seg[pos..];
        let Some((eq_pos, eq_len)) = find_kv_eq(rem) else {
            out.push_str(rem);
            break;
        };
        let key_cand = &rem[..eq_pos];
        let eq_tok = &rem[eq_pos..eq_pos + eq_len];
        let after_eq = &rem[eq_pos + eq_len..];
        let key = if let Some((sub_delim, dlen)) = rfind_sub_delim(key_cand) {
            out.push_str(&key_cand[..sub_delim + dlen]);
            &key_cand[sub_delim + dlen..]
        } else {
            key_cand
        };
        out.push_str(key);
        out.push_str(eq_tok);
        let eq_offset = eq_pos + eq_len;
        if is_sensitive_query_key(key) {
            out.push_str("***");
            if let Some((delim_off, dlen)) = find_next_kv_delim(after_eq, true) {
                out.push_str(&after_eq[delim_off..delim_off + dlen]);
                pos += eq_offset + delim_off + dlen;
            } else {
                break;
            }
        } else if let Some((delim_off, dlen)) = find_next_kv_delim(after_eq, false) {
            out.push_str(&after_eq[..delim_off + dlen]);
            pos += eq_offset + delim_off + dlen;
        } else {
            out.push_str(after_eq);
            break;
        }
    }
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
        || norm.ends_with("passphrase")
        || norm.ends_with("passcode")
        || norm.ends_with("secret")
        || norm.ends_with("token")
        || norm.ends_with("key")
        || norm.ends_with("sig")
        || norm.ends_with("signature")
        || norm.ends_with("auth")
        || norm.ends_with("credentials")
        || norm.ends_with("credential")
        || norm.ends_with("cred")
        || norm.ends_with("login")
        || norm.ends_with("userinfo")
        || norm.ends_with("community")
}

fn is_sensitive_query_key(raw_key: &str) -> bool {
    let decoded = percent_decode(raw_key);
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

/// Percent-encode a string for URI path/query/authority components (RFC 3986 unreserved).
#[must_use]
pub fn percent_encode(s: &str) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

/// UTF-8-aware percent decoding (`%XX` -> raw bytes -> UTF-8 lossy).
#[must_use]
pub fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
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

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Format `host:port`, wrapping bare IPv6 literals in `[...]`.
#[must_use]
pub fn format_host_port(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// Parsed network URI (`scheme://[user[:pass]@]host[:port][/path][?query]`).
#[derive(Clone, PartialEq, Eq)]
pub struct NetworkUri {
    /// Lowercased URI scheme (`ipp`, `ipps`, `http`, `https`, `lpd`, `socket`).
    pub scheme: String,
    /// Optional percent-decoded username.
    pub username: Option<String>,
    /// Optional percent-decoded password.
    pub password: Option<String>,
    /// Unbracketed hostname or IPv4/IPv6 literal.
    pub host: String,
    /// Non-zero TCP port.
    pub port: u16,
    /// Path starting with `/` (or `/` when absent).
    pub path: String,
    /// Optional raw query string (without leading `?`).
    pub query: Option<String>,
}

impl fmt::Debug for NetworkUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted_query = self.query.as_deref().map(redact_kv_query);
        f.debug_struct("NetworkUri")
            .field("scheme", &self.scheme)
            .field("username", &self.username.as_ref().map(|_| "***"))
            .field("password", &self.password.as_ref().map(|_| "***"))
            .field("host", &self.host)
            .field("port", &self.port)
            .field("path", &self.path)
            .field("query", &redacted_query)
            .finish()
    }
}

impl Drop for NetworkUri {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            if let Some(u) = &mut self.username {
                sys::zeroize_string(u);
            }
            if let Some(p) = &mut self.password {
                sys::zeroize_string(p);
            }
            if let Some(q) = &mut self.query {
                sys::zeroize_string(q);
            }
        }
    }
}

impl NetworkUri {
    /// Parse a network URI, rejecting control characters, spaces, CRLF
    /// injection, empty hosts, malformed IPv6 brackets, and port `0`.
    #[must_use]
    pub fn parse(uri: &str, default_port: u16) -> Option<Self> {
        if default_port == 0 || uri.bytes().any(|b| b.is_ascii_control()) {
            return None;
        }
        let (scheme_raw, rest) = uri.split_once("://")?;
        if scheme_raw.is_empty()
            || !scheme_raw
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
        {
            return None;
        }
        let scheme = scheme_raw.to_ascii_lowercase();
        let rest = rest.split('#').next().unwrap_or(rest);
        let auth_end = rest.find(['/', '?']).unwrap_or(rest.len());
        let authority = &rest[..auth_end];
        let after_auth = &rest[auth_end..];

        let (path_raw, query) = match after_auth.split_once('?') {
            Some((p, q)) => (p, Some(q.to_string())),
            None => (after_auth, None),
        };
        if path_raw.bytes().any(|b| b.is_ascii_control() || b == b' ') {
            return None;
        }
        if query
            .as_deref()
            .is_some_and(|q| q.bytes().any(|b| b.is_ascii_control() || b == b' '))
        {
            return None;
        }
        let path = if path_raw.is_empty() {
            "/".to_string()
        } else {
            path_raw.to_string()
        };

        let (username, password, hostport) = match authority.rsplit_once('@') {
            Some((userinfo, hp)) => match userinfo.split_once(':') {
                Some((u, p)) => (Some(percent_decode(u)), Some(percent_decode(p)), hp),
                None => (Some(percent_decode(userinfo)), None, hp),
            },
            None => (None, None, authority),
        };

        let (host, port) = parse_host_port(hostport, default_port)?;
        Some(Self {
            scheme,
            username,
            password,
            host,
            port,
            path,
            query,
        })
    }

    /// Return `host:port` (or `[ipv6]:port`) suitable for `Host:` headers and sockets.
    #[must_use]
    pub fn host_port(&self) -> String {
        format_host_port(&self.host, self.port)
    }

    /// Return a sanitized URI without userinfo or query parameters.
    #[must_use]
    pub fn clean_uri(&self, scheme_override: Option<&str>) -> String {
        let scheme = scheme_override.unwrap_or(&self.scheme);
        format!("{scheme}://{}{}", self.host_port(), self.path)
    }
}

fn parse_host_port(hostport: &str, default_port: u16) -> Option<(String, u16)> {
    if hostport.is_empty() || hostport.bytes().any(|b| b.is_ascii_control() || b == b' ') {
        return None;
    }
    if let Some(rest) = hostport.strip_prefix('[') {
        let (inside, tail) = rest.split_once(']')?;
        if inside.is_empty() || inside.parse::<Ipv6Addr>().is_err() {
            return None;
        }
        let port = if tail.is_empty() {
            default_port
        } else {
            let p_str = tail.strip_prefix(':')?;
            parse_nonzero_port(p_str)?
        };
        return Some((inside.to_string(), port));
    }
    if hostport.contains('[') || hostport.contains(']') {
        return None;
    }
    let (host, port) = match hostport.split_once(':') {
        Some((h, p)) => {
            if p.contains(':') {
                // Unbracketed IPv6 literal is invalid in a URI authority.
                return None;
            }
            (h, parse_nonzero_port(p)?)
        }
        None => (hostport, default_port),
    };
    if host.is_empty() {
        return None;
    }
    Some((host.to_string(), port))
}

fn parse_nonzero_port(s: &str) -> Option<u16> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let port: u16 = s.parse().ok()?;
    (port > 0).then_some(port)
}

/// Parse a boolean-like configuration/environment string.
#[must_use]
pub fn parse_env_bool(val: Option<&str>) -> Option<bool> {
    let v = val?.trim();
    if v.eq_ignore_ascii_case("yes")
        || v.eq_ignore_ascii_case("true")
        || v.eq_ignore_ascii_case("1")
        || v.eq_ignore_ascii_case("on")
    {
        Some(true)
    } else if v.eq_ignore_ascii_case("no")
        || v.eq_ignore_ascii_case("false")
        || v.eq_ignore_ascii_case("0")
        || v.eq_ignore_ascii_case("off")
    {
        Some(false)
    } else {
        None
    }
}

/// SSRF policy for network backends (`ipp`, `lpd`, `socket`, `snmp`, `dnssd`).
///
/// Always blocks:
///  * Port `0`
///  * Unspecified addresses (`0.0.0.0`, `::`)
///  * Cloud metadata & link-local addresses (`169.254.0.0/16` including
///    `169.254.169.254`, `100.100.100.200`, `fd00:ec2::254`, `fe80::/10`)
///  * IPv4-mapped IPv6 encodings of blocked IPv4 targets (e.g. `::ffff:169.254.169.254`)
///  * Broadcast and multicast addresses
///
/// Loopback (`127.0.0.0/8`, `::1`) is blocked by default unless explicitly
/// enabled via `CUPS_ALLOW_LOOPBACK_BACKENDS=yes|1|true`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SsrfPolicy {
    /// Permit loopback destinations (`127.0.0.0/8`, `::1`).
    pub allow_loopback: bool,
}

impl SsrfPolicy {
    /// Build policy from `CUPS_ALLOW_LOOPBACK_BACKENDS`.
    #[must_use]
    pub fn from_env() -> Self {
        Self::from_env_value(env::var("CUPS_ALLOW_LOOPBACK_BACKENDS").ok().as_deref())
    }

    /// Build policy from an explicit env-var value (unit-test friendly).
    #[must_use]
    pub fn from_env_value(val: Option<&str>) -> Self {
        Self {
            allow_loopback: parse_env_bool(val).unwrap_or(false),
        }
    }

    /// Validate a single IP address against the SSRF policy.
    pub fn check_ip(self, ip: IpAddr) -> io::Result<()> {
        let normalized = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
            IpAddr::V4(v4) => IpAddr::V4(v4),
        };
        match normalized {
            IpAddr::V4(v4) => self.check_v4(v4),
            IpAddr::V6(v6) => self.check_v6(v6),
        }
    }

    fn check_v4(self, v4: Ipv4Addr) -> io::Result<()> {
        if v4.octets()[0] == 0 {
            return Err(ssrf_err("unspecified/0.0.0.0/8 address is blocked"));
        }
        if v4.is_link_local() {
            return Err(ssrf_err("link-local/metadata address is blocked"));
        }
        if v4 == Ipv4Addr::new(100, 100, 100, 200) {
            return Err(ssrf_err("cloud metadata address is blocked"));
        }
        if v4.is_broadcast() || v4.is_multicast() {
            return Err(ssrf_err("broadcast/multicast address is blocked"));
        }
        if v4.is_loopback() && !self.allow_loopback {
            return Err(ssrf_err(
                "loopback address is blocked (set CUPS_ALLOW_LOOPBACK_BACKENDS=yes to allow)",
            ));
        }
        Ok(())
    }

    fn check_v6(self, v6: Ipv6Addr) -> io::Result<()> {
        if v6.is_unspecified() {
            return Err(ssrf_err("unspecified IPv6 address is blocked"));
        }
        if v6.is_loopback() {
            if self.allow_loopback {
                return Ok(());
            }
            return Err(ssrf_err(
                "IPv6 loopback address is blocked (set CUPS_ALLOW_LOOPBACK_BACKENDS=yes to allow)",
            ));
        }
        // RFC 8215 local-use NAT64 (`64:ff9b:1::/48`) embeds IPv4 at arbitrary prefix
        // lengths; RFC 4380 Teredo (`2001:0000::/32`) tunnels obfuscated IPv4;
        // deprecated RFC 3879 site-local (`fec0::/10`). Block all three unconditionally.
        let segs = v6.segments();
        if segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001 {
            return Err(ssrf_err("local-use NAT64 IPv6 address is blocked"));
        }
        if segs[0] == 0x2001 && segs[1] == 0x0000 {
            return Err(ssrf_err("Teredo IPv6 address is blocked"));
        }
        if (segs[0] & 0xffc0) == 0xfec0 {
            return Err(ssrf_err("deprecated site-local IPv6 address is blocked"));
        }
        // Normalize IPv6 transition/embedded IPv4 forms (`::/96` IPv4-compatible,
        // `::ffff:0:0:0/96` IPv4-translated SIIT, `64:ff9b::/96` NAT64, `2002::/16` 6to4)
        // and block private, CGNAT, loopback, link-local, metadata, and 0.0.0.0/8 targets.
        if let Some(embedded) = embedded_transition_ipv4(v6) {
            self.check_v4(embedded)?;
            let o = embedded.octets();
            let is_cgnat = o[0] == 100 && (o[1] & 0xc0) == 64;
            if embedded.is_private() || embedded.is_loopback() || is_cgnat {
                return Err(ssrf_err(
                    "IPv6-embedded private/loopback IPv4 address is blocked",
                ));
            }
        }
        // AWS IPv6 IMDS (`fd00:ec2::254`).
        if v6 == Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254) {
            return Err(ssrf_err("IPv6 cloud metadata address is blocked"));
        }
        // IPv6 link-local `fe80::/10` (includes link-local metadata `fe80::a9fe:a9fe`).
        if (segs[0] & 0xffc0) == 0xfe80 {
            return Err(ssrf_err("IPv6 link-local/metadata address is blocked"));
        }
        if v6.is_multicast() {
            return Err(ssrf_err("IPv6 multicast address is blocked"));
        }
        Ok(())
    }

    /// Validate a [`SocketAddr`] (port and IP).
    pub fn check_socket_addr(self, addr: SocketAddr) -> io::Result<()> {
        if addr.port() == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid port 0",
            ));
        }
        self.check_ip(addr.ip())
    }

    /// Resolve `host:port` once and validate every resolved address against the
    /// SSRF policy (prevents dual-record / rebinding bypasses).
    pub fn resolve_checked(self, host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
        if port == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid port 0",
            ));
        }
        if host.is_empty() || host.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid hostname",
            ));
        }
        let target = format_host_port(host, port);
        let addrs: Vec<SocketAddr> = target.to_socket_addrs()?.collect();
        if addrs.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                format!("no addresses resolved for {host}"),
            ));
        }
        for &addr in &addrs {
            self.check_socket_addr(addr)?;
        }
        Ok(addrs)
    }

    /// Resolve `host:port`, validate all resolved targets against SSRF policy,
    /// and connect directly to a validated [`SocketAddr`] with `timeout`.
    pub fn connect_checked(
        self,
        host: &str,
        port: u16,
        timeout: Duration,
    ) -> io::Result<(TcpStream, SocketAddr)> {
        let addrs = self.resolve_checked(host, port)?;
        let mut last_err = None;
        for addr in addrs {
            match TcpStream::connect_timeout(&addr, timeout) {
                Ok(stream) => return Ok((stream, addr)),
                Err(e) => last_err = Some(e),
            }
        }
        Err(last_err.unwrap_or_else(|| io::Error::other("connection failed")))
    }
}

fn embedded_transition_ipv4(v6: Ipv6Addr) -> Option<Ipv4Addr> {
    let s = v6.segments();
    let o = v6.octets();
    if matches!(
        s[..6],
        [0, 0, 0, 0, 0 | 0xffff, 0] | [0x0064, 0xff9b, 0, 0, 0, 0]
    ) {
        return Some(Ipv4Addr::new(o[12], o[13], o[14], o[15]));
    }
    if s[0] == 0x2002 {
        return Some(Ipv4Addr::new(o[2], o[3], o[4], o[5]));
    }
    None
}

fn ssrf_err(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, format!("ssrf: {msg}"))
}

/// Reject relative paths, control characters (including NUL/CR/LF), and `..`
/// traversal components.
pub fn validate_no_traversal(path: &str) -> io::Result<()> {
    if path.is_empty() || path.chars().any(char::is_control) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid path"));
    }
    let p = Path::new(path);
    if !p.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path must be absolute",
        ));
    }
    for comp in p.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "path traversal ('..') is forbidden",
            ));
        }
    }
    Ok(())
}

/// Return `true` if `err` represents a transient device unavailability
/// condition (`ENOENT`, `EBUSY`, `EAGAIN`/`EWOULDBLOCK`) that local device
/// backends (`usb`, `serial`, `parallel`) should map to `CUPS_BACKEND_RETRY`.
#[must_use]
pub fn is_retryable_device_error(err: &io::Error) -> bool {
    if matches!(
        err.kind(),
        io::ErrorKind::NotFound | io::ErrorKind::WouldBlock | io::ErrorKind::ResourceBusy
    ) {
        return true;
    }
    #[cfg(unix)]
    if let Some(raw) = err.raw_os_error() {
        if raw == libc::ENOENT
            || raw == libc::EBUSY
            || raw == libc::EAGAIN
            || raw == libc::EWOULDBLOCK
        {
            return true;
        }
    }
    false
}

/// Safely open a character device under `/dev/` (prefix check, kernel-enforced
/// zero-symlink traversal via `openat2(RESOLVE_NO_SYMLINKS)` / component-wise
/// `openat(O_NOFOLLOW)`, `O_NONBLOCK` during open, optional `O_NOCTTY`, `fstat`
/// `S_ISCHR` verification, and clearing `O_NONBLOCK` afterward).
pub fn open_char_device(path: &str, read: bool, write: bool, no_ctty: bool) -> io::Result<File> {
    open_char_device_with_prefixes(path, &["/dev/"], read, write, no_ctty)
}

/// Safely open a character device whose lexical path matches one of
/// `allowed_prefixes` (each should be an absolute `/dev/...` path prefix)
/// without following symlinks in any path component, leaving `O_NONBLOCK`
/// enabled so serial callers can apply `CLOCAL` before calling
/// `yindle_sys::clear_nonblock`.
pub fn open_char_device_nonblock_with_prefixes(
    path: &str,
    allowed_prefixes: &[&str],
    read: bool,
    write: bool,
    no_ctty: bool,
) -> io::Result<File> {
    validate_no_traversal(path)?;
    if path
        .split('/')
        .skip(1)
        .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "non-canonical device path is forbidden",
        ));
    }
    let safe_display = sanitize_field(path);
    let allowed = allowed_prefixes.iter().any(|prefix| {
        if prefix.ends_with('/') {
            path.starts_with(prefix) && path.len() > prefix.len()
        } else {
            path.starts_with(prefix)
        }
    });
    if !allowed {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("device path {safe_display} outside allowed /dev/ prefix"),
        ));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        let acc = match (read, write) {
            (true, true) => libc::O_RDWR,
            (false, true) => libc::O_WRONLY,
            _ => libc::O_RDONLY,
        };
        let mut flags = acc | libc::O_NONBLOCK;
        if no_ctty {
            flags |= libc::O_NOCTTY;
        }
        let file = match sys::open_no_symlinks(path, flags) {
            Ok(f) => f,
            Err(e) if matches!(e.raw_os_error(), Some(libc::ELOOP | libc::ENOTDIR)) => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("symlink or non-directory component in {safe_display} is forbidden"),
                ));
            }
            Err(e) if e.raw_os_error() == Some(libc::ENXIO) => {
                // Opening a readerless FIFO with `O_WRONLY | O_NONBLOCK` yields `ENXIO`.
                if std::fs::symlink_metadata(path).is_ok_and(|m| !m.file_type().is_char_device()) {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!("{safe_display} is not a character device"),
                    ));
                }
                return Err(e);
            }
            Err(e) => return Err(e),
        };
        let meta = file.metadata()?;
        if !meta.file_type().is_char_device() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("{safe_display} is not a character device"),
            ));
        }
        Ok(file)
    }
    #[cfg(not(unix))]
    {
        let mut opts = std::fs::OpenOptions::new();
        opts.read(read).write(write);
        let _ = no_ctty;
        opts.open(path)
    }
}

/// Safely open a character device whose lexical path matches one of
/// `allowed_prefixes` (each should be an absolute `/dev/...` path prefix)
/// without following symlinks in any path component (`sys::open_no_symlinks`
/// with `O_NONBLOCK` + optional `O_NOCTTY` + `fstat` `S_ISCHR`), then clears
/// `O_NONBLOCK` for blocking I/O.
pub fn open_char_device_with_prefixes(
    path: &str,
    allowed_prefixes: &[&str],
    read: bool,
    write: bool,
    no_ctty: bool,
) -> io::Result<File> {
    let file =
        open_char_device_nonblock_with_prefixes(path, allowed_prefixes, read, write, no_ctty)?;
    #[cfg(unix)]
    sys::clear_nonblock(&file)?;
    Ok(file)
}

/// Sanitize a single backend stderr log message so untrusted strings cannot
/// inject CR/LF or other control characters to forge `ERROR:`/`INFO:`/`STATE:` lines.
#[must_use]
pub fn sanitize_log_line(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\r' | '\n' | '\t' => out.push(' '),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

fn emit_line(out: &mut impl Write, prefix: &str, msg: &str) {
    let clean = sanitize_field(msg);
    let _ = writeln!(out, "{prefix}: {clean}");
}

fn emit_log_line(out: &mut impl Write, prefix: &str, args: std::fmt::Arguments<'_>) {
    let clean = sanitize_log_line(&format!("{args}"));
    let _ = writeln!(out, "{prefix}: {clean}");
}

/// `DEBUG:` line on stderr (consumed by the scheduler's filter log).
pub fn debug(args: std::fmt::Arguments<'_>) {
    let mut err = io::stderr().lock();
    emit_log_line(&mut err, "DEBUG", args);
}

/// `INFO:` line on stderr → `error_log`.
pub fn info(args: std::fmt::Arguments<'_>) {
    let mut err = io::stderr().lock();
    emit_log_line(&mut err, "INFO", args);
}

/// `WARNING:` line on stderr → `error_log`.
pub fn warn(args: std::fmt::Arguments<'_>) {
    let mut err = io::stderr().lock();
    emit_log_line(&mut err, "WARNING", args);
}

/// `ERROR:` line on stderr → `error_log`.
pub fn error(args: std::fmt::Arguments<'_>) {
    let mut err = io::stderr().lock();
    emit_log_line(&mut err, "ERROR", args);
}

/// `STATE:` printer state-reason update on stderr (sanitized).
pub fn state(reason: &str) {
    let mut err = io::stderr().lock();
    emit_line(&mut err, "STATE", reason);
}

/// `PAGE:` page-accounting update on stderr.
pub fn page(page_num: u32, copies: i32) {
    eprintln!("PAGE: {page_num} {copies}");
}

/// `ATTR:` printer attribute update on stderr (sanitized).
pub fn attr(key: &str, value: &str) {
    let mut err = io::stderr().lock();
    let k = sanitize_token(key);
    let v = sanitize_field(value);
    if !k.is_empty() {
        let _ = writeln!(err, "ATTR: {k}={v}");
    }
}

/// Test-friendly dispatch: returns the `CUPS_BACKEND_*` exit code without calling `exit()`.
pub fn run_with<I, D, P>(argv: I, device_uri: String, discover: D, print: P) -> i32
where
    I: Iterator<Item = String>,
    D: FnOnce() -> i32,
    P: FnOnce(Invocation) -> i32,
{
    match parse_mode_with_uri(argv, device_uri) {
        Mode::Discover => discover(),
        Mode::Print(inv) => print(inv),
        Mode::InvalidArgs(count) => {
            error(format_args!(
                "backend: invalid argument count ({count}); expected 0 (discover) or 5-6 (print)"
            ));
            code::FAILED
        }
    }
}

/// Run a backend main: `discover()` when `argv.len() <= 1`, `print(inv)` when
/// `argv.len()` is 6 or 7, or `CUPS_BACKEND_FAILED` for invalid argument counts.
pub fn run<D, P>(discover: D, print: P) -> !
where
    D: FnOnce() -> i32,
    P: FnOnce(Invocation) -> i32,
{
    let code = run_with(
        env::args(),
        env::var("DEVICE_URI").unwrap_or_default(),
        discover,
        print,
    );
    std::process::exit(code)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn parse_discovery_and_print() {
        let none = parse_with_uri(["ipp".to_string()].into_iter(), String::new());
        assert!(none.is_none());

        let argv = [
            "ipp",
            "42",
            "alice",
            "Report",
            "3",
            "sides=two-sided-long-edge",
            "/tmp/job.pdf",
        ]
        .into_iter()
        .map(String::from);
        let inv = parse_with_uri(argv, "ipp://printer.local/ipp/print".into()).unwrap();
        assert_eq!(inv.job_id, 42);
        assert_eq!(inv.user, "alice");
        assert_eq!(inv.title, "Report");
        assert_eq!(inv.copies, 3);
        assert_eq!(inv.options, "sides=two-sided-long-edge");
        assert_eq!(inv.file.as_deref(), Some("/tmp/job.pdf"));
        assert_eq!(inv.device_uri, "ipp://printer.local/ipp/print");

        // Also cover parse() wrapper with short argv.
        assert!(parse(["prog".to_string()].into_iter()).is_none());
    }

    #[test]
    fn run_with_dispatches_both_modes() {
        let rc_disc = run_with(
            ["backend".to_string()].into_iter(),
            String::new(),
            || code::OK,
            |_| code::FAILED,
        );
        assert_eq!(rc_disc, code::OK);

        let argv = ["backend", "1", "u", "t", "1", ""]
            .into_iter()
            .map(String::from);
        let rc_print = run_with(
            argv,
            "socket://10.0.0.1".into(),
            || code::FAILED,
            |inv| {
                assert_eq!(inv.job_id, 1);
                code::RETRY
            },
        );
        assert_eq!(rc_print, code::RETRY);
        // Empty argv (argc == 0) also dispatches to discovery.
        assert_eq!(
            parse_mode_with_uri(std::iter::empty(), String::new()),
            Mode::Discover
        );
        // BUG-97: invalid argc (2..=5 and > 7) must fail with CUPS_BACKEND_FAILED, never discover!
        for bad_argc in [2usize, 3, 4, 5, 8, 9] {
            let argv: Vec<String> = (0..bad_argc).map(|i| format!("arg{i}")).collect();
            assert_eq!(
                parse_mode_with_uri(argv.clone().into_iter(), String::new()),
                Mode::InvalidArgs(bad_argc),
                "argc={bad_argc}"
            );
            assert!(parse_with_uri(argv.clone().into_iter(), String::new()).is_none());
            let mut ran_discover = false;
            let mut ran_print = false;
            let rc = run_with(
                argv.into_iter(),
                String::new(),
                || {
                    ran_discover = true;
                    code::OK
                },
                |_| {
                    ran_print = true;
                    code::OK
                },
            );
            assert_eq!(rc, code::FAILED, "argc={bad_argc}");
            assert!(!ran_discover, "argc={bad_argc} must not run discovery");
            assert!(!ran_print, "argc={bad_argc} must not run print");
        }
        // `--help` (argc == 2) fails closed instead of running discovery.
        let rc_help = run_with(
            ["ipp".to_string(), "--help".to_string()].into_iter(),
            String::new(),
            || code::OK,
            |_| code::OK,
        );
        assert_eq!(rc_help, code::FAILED);
    }

    #[test]
    fn crypto22_community_and_plus_tail_redaction() {
        // SNMP community query keys and *community suffixes redacted.
        for (input, expected) in [
            (
                "snmp://printer/?community=private123",
                "snmp://printer/?community=***",
            ),
            (
                "snmp://printer/?snmp_community=corpSec&waitjob=false",
                "snmp://printer/?snmp_community=***&waitjob=false",
            ),
            (
                "snmp://printer/?read-community1=secVal",
                "snmp://printer/?read-community1=***",
            ),
            (
                "ipp://printer/ipp?%63ommunity=hidden",
                "ipp://printer/ipp?%63ommunity=***",
            ),
            // `+` and `%2B` must never terminate an already-sensitive parameter value!
            (
                "ipp://printer.local/ipp/print?token=abc+x=SECRET_SUFFIX",
                "ipp://printer.local/ipp/print?token=***",
            ),
            (
                "ipp://printer.local/ipp/print?token=abc%2Bx=SECRET_SUFFIX&waitjob=false",
                "ipp://printer.local/ipp/print?token=***&waitjob=false",
            ),
            (
                "ipp://printer.local/ipp/print?password=p1%2bk=SECRET_TAIL",
                "ipp://printer.local/ipp/print?password=***",
            ),
            (
                "ipp://printer.local/ipp/print?token=abc+x=SECRET+y=MORE&ok=1",
                "ipp://printer.local/ipp/print?token=***&ok=1",
            ),
        ] {
            let got = redact_uri(input);
            assert_eq!(got, expected, "input={input}");
            assert!(!got.contains("SECRET"), "leaked secret for {input}: {got}");
            assert!(
                !got.contains("private123") && !got.contains("corpSec"),
                "leaked community for {input}: {got}"
            );
        }
    }

    #[test]
    fn bug97_network_uri_controls_and_ssrf_ipv6_ranges() {
        // Control chars and spaces rejected across hostport, path_raw, and query.
        for bad in [
            "ipp://host:631/ipp/print?a=1 HTTP/1.1",
            "ipp://host:631/ipp/print?a=1\x00b=2",
            "ipp://host:631/ipp/print?a=1\x07b=2",
            "ipp://host:631/ipp/print?a=1\x7fb=2",
            "ipp://host\x07:631/ipp/print",
            "ipp://host:631/ipp/\x0bprint",
            "ipp://host:631/ipp/\x7fprint",
        ] {
            assert!(
                NetworkUri::parse(bad, 631).is_none(),
                "must reject control/space in {bad:?}"
            );
        }
        assert!(parse_host_port("host\x00:631", 631).is_none());
        assert!(parse_host_port("host\x7f:631", 631).is_none());
        assert!(parse_host_port("host :631", 631).is_none());

        // SSRF blocks RFC 8215 NAT64 64:ff9b:1::/48, RFC 4380 Teredo 2001:0000::/32, and fec0::/10.
        let strict = SsrfPolicy {
            allow_loopback: false,
        };
        let allow_lo = SsrfPolicy {
            allow_loopback: true,
        };
        for ip_str in [
            "64:ff9b:1::169.254.169.254",
            "64:ff9b:1::127.0.0.1",
            "64:ff9b:1:ffff::1",
            "2001:0000:4136:e378:8000:63bf:3fff:fdd2",
            "2001::1",
            "fec0::1",
            "fed0::1",
            "feff::ffff",
        ] {
            let ip: IpAddr = ip_str.parse().unwrap();
            assert!(strict.check_ip(ip).is_err(), "strict must block {ip_str}");
            assert!(
                allow_lo.check_ip(ip).is_err(),
                "allow_lo must block {ip_str}"
            );
        }
        // Adjacent non-blocked IPv6 prefixes remain allowed (`fe80..=febf` is link-local).
        for ok in ["64:ff9b:2::1", "2001:db8::1", "fe7f::1"] {
            let ip: IpAddr = ok.parse().unwrap();
            assert!(strict.check_ip(ip).is_ok(), "must allow {ok}");
        }

        // Non-blocking char device open works on `/dev/null` and rejects symlinks/regular files.
        let nb = open_char_device_nonblock_with_prefixes("/dev/null", &["/dev/"], true, true, true)
            .unwrap();
        #[cfg(unix)]
        sys::clear_nonblock(&nb).unwrap();
        drop(nb);

        // Intermediate directory symlink pointing to `/dev` rejected atomically by `open_no_symlinks`.
        #[cfg(unix)]
        {
            let tmp = sys::TempDir::new("pw-bc-symdir-").unwrap();
            let canon_tmp = std::fs::canonicalize(tmp.path()).unwrap();
            let sym_dev = canon_tmp.join("devlink");
            std::os::unix::fs::symlink("/dev", &sym_dev).unwrap();
            let prefix = format!("{}/", canon_tmp.display());
            let target = sym_dev.join("null");
            let err = open_char_device_with_prefixes(
                &target.to_string_lossy(),
                &[prefix.as_str()],
                true,
                true,
                true,
            )
            .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        }

        // Retryable device error classification (BUG-101).
        assert!(is_retryable_device_error(&io::Error::new(
            io::ErrorKind::NotFound,
            "unplugged"
        )));
        assert!(is_retryable_device_error(&io::Error::new(
            io::ErrorKind::WouldBlock,
            "eagain"
        )));
        assert!(is_retryable_device_error(&io::Error::new(
            io::ErrorKind::ResourceBusy,
            "ebusy"
        )));
        assert!(!is_retryable_device_error(&io::Error::new(
            io::ErrorKind::PermissionDenied,
            "eacces"
        )));
    }

    #[test]
    fn document_reads_file_and_errors_on_missing() {
        let dir = env::temp_dir().join(format!("pw-bc-doc-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("sample.txt");
        std::fs::write(&file, b"hello world").unwrap();

        let inv = Invocation {
            job_id: 1,
            user: "u".into(),
            title: "t".into(),
            copies: 1,
            options: String::new(),
            file: Some(file.to_string_lossy().into_owned()),
            device_uri: String::new(),
        };
        let mut r = document(&inv).unwrap();
        let mut buf = String::new();
        r.read_to_string(&mut buf).unwrap();
        assert_eq!(buf, "hello world");

        let mut inv_stdin = inv.clone();
        inv_stdin.file = None;
        assert!(document(&inv_stdin).is_ok());

        let mut inv_bad = inv;
        inv_bad.file = Some(dir.join("missing").to_string_lossy().into_owned());
        assert!(document(&inv_bad).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn discovery_sanitization_blocks_injection() {
        assert_eq!(
            sanitize_field("HP \"Laser\"\r\nnetwork evil://x \"a\" \"b\"\x00\x07"),
            "HP Laser  network evil://x a b"
        );
        assert_eq!(sanitize_token("ipp://h/p\r\n \"bad\""), "ipp://h/pbad");

        let line = format_report(
            "network\n",
            "ipp://10.0.0.5/ipp/print",
            "Evil \"Model\"\nfake line",
            "Info\r\t\"quoted\"",
            Some("MFG:HP;\"MDL:X\n"),
        )
        .unwrap();
        assert!(!line.contains('\n'));
        assert!(!line.contains('\r'));
        assert_eq!(
            line,
            "network ipp://10.0.0.5/ipp/print \"Evil Model fake line\" \"Info  quoted\" \"MFG:HP;MDL:X\""
        );

        assert!(format_report("", "ipp://x", "m", "i", None).is_none());
        assert!(format_report("network", "   ", "m", "i", None).is_none());

        let mut buf = Vec::new();
        report_to(&mut buf, "direct", "usb://hp/lj", "HP", "HP USB", None).unwrap();
        let rep = String::from_utf8(buf).unwrap();
        assert_eq!(rep, "direct usb://hp/lj \"HP\" \"HP USB\"\n");
        // Empty class writes nothing.
        let mut buf2 = Vec::new();
        report_to(&mut buf2, "", "usb://hp/lj", "HP", "HP USB", None).unwrap();
        assert_eq!(buf2, [] as [u8; 0]);
    }

    #[test]
    fn uri_credential_redaction() {
        let cases = [
            ("ipp://alice:s3cr3t@printer.local:631/ipp/print", "ipp://***@printer.local:631/ipp/print"),
            ("ipps://user:p@ss:word@192.168.1.5/ipp/print?a=b", "ipps://***@192.168.1.5/ipp/print?a=b"),
            ("ipp://printer.local:631/printers/user@dept", "ipp://printer.local:631/printers/user@dept"),
            ("ipp://printer.local:631/printers/user@dept?waitjob=false", "ipp://printer.local:631/printers/user@dept?waitjob=false"),
            ("ipp://printer.local:631/ipp/print?email=user@dept.example", "ipp://printer.local:631/ipp/print?email=user@dept.example"),
            ("socket://[::1]:9100", "socket://[::1]:9100"),
            (
                "dnssd://HP%20Office%20%40%20srv._ipps._tcp.local./printers/q?uuid=urn:uuid:1111",
                "dnssd://HP%20Office%20%40%20srv._ipps._tcp.local./printers/q?uuid=urn:uuid:1111",
            ),
            ("file:///dev/null", "file:///dev/null"),
            ("not-a-uri", "not-a-uri"),
            // Unescaped '/', '?', '#' in userinfo.
            ("ipp://user:pa/ss@host/ipp/print", "ipp://***@host/ipp/print"),
            ("ipp://user:pa?ss@host/ipp/print", "ipp://***@host/ipp/print"),
            ("ipp://user:pa#ss@host/ipp/print", "ipp://***@host/ipp/print"),
            ("ipp://user:1234/56@host/ipp/print", "ipp://***@host/ipp/print"),
            ("smb://DOMAIN/user:pass@host/share", "smb://***@host/share"),
            ("ipp://user/pass@host/ipp/print", "ipp://***@host/ipp/print"),
            ("ipp://user?pass@host/ipp/print", "ipp://***@host/ipp/print"),
            ("ipp://user#pass@host/ipp/print", "ipp://***@host/ipp/print"),
            ("ipp://user:p@ss/word@host/ipp/print", "ipp://***@host/ipp/print"),
            ("ipp://user:pa/ss@[::1]:631/ipp/print?email=a@b", "ipp://***@[::1]:631/ipp/print?email=a@b"),
            ("ipp://user:pa@:631/u2:p2@goodhost/p", "ipp://***@goodhost/p"),
            ("ipp:///user:pass@goodhost/p", "ipp://***@goodhost/p"),
            ("ipp:///user:pass@:631/p", "ipp://<redacted>"),
            ("ipp://?password=s3cr3t", "ipp://?password=***"),
            ("ipp://?justfrag", "ipp://<redacted>"),
            ("ipp://?user:pass@goodhost/p", "ipp://***@goodhost/p"),
            // `scheme:` without `//`.
            ("parallel:/dev/lp0", "parallel:/dev/lp0"),
            ("serial:/dev/ttyS0?baud=9600+bits=8", "serial:/dev/ttyS0?baud=9600+bits=8"),
            ("serial:/dev/ttyS0?baud=9600+password=s3cr3t+bits=8", "serial:/dev/ttyS0?baud=9600+password=***"),
            ("ipp:alice:s3cr3t@printer.local:631/ipp/print", "ipp:***@printer.local:631/ipp/print"),
            ("ipp:alice:pa/ss@printer.local:631/ipp/print", "ipp:***@printer.local:631/ipp/print"),
            ("ipp:alice:s3cr3t@:631/bob:pw@goodhost/p", "ipp:***@goodhost/p"),
            ("foo:alice:s3cr3t@:631/bob:pw@goodhost/p", "foo:***@goodhost/p"),
            ("foo:alice@[bad/bob@goodhost/p", "***@goodhost/p"),
            ("ipp:/alice:s3cr3t@printer.local:631/ipp/print", "ipp:/***@printer.local:631/ipp/print"),
            ("ipp:/alice:s3cr3t@:631/p", "ipp:<redacted>"),
            ("ipp:", "ipp:"),
            ("foo:", "<redacted>"),
            ("foo:user@goodhost/p", "***@goodhost/p"),
            ("foo:user@:631/p", "<redacted>"),
            ("ipp:user@:631/p", "ipp:<redacted>"),
            ("file:relative/path?password=secret", "file:relative/path?password=***"),
            ("urn:uuid:12345678-1234-1234-1234-123456789abc", "urn:uuid:12345678-1234-1234-1234-123456789abc"),
            ("localhost:631", "localhost:631"),
            ("192.168.1.1:631", "192.168.1.1:631"),
            ("192.168.1.1:bad", "<redacted>"),
            // Credential-like query and fragment parameters + schemeless inputs.
            ("ipp://printer.local/ipp/print?password=s3cr3t&waitjob=false", "ipp://printer.local/ipp/print?password=***&waitjob=false"),
            (
                "ipps://printer.local/ipp/print?passwd=a&pwd=b&secret=c&token=d&auth=e&api_key=f&apikey=g",
                "ipps://printer.local/ipp/print?passwd=***&pwd=***&secret=***&token=***&auth=***&api_key=***&apikey=***",
            ),
            (
                "ipp://printer.local/ipp/print?TOKEN=abc+def==&X-Api-Key=xyz&%70assword=123#access_token=fragsec",
                "ipp://printer.local/ipp/print?TOKEN=***&X-Api-Key=***&%70assword=***#access_token=***",
            ),
            ("ipp://printer.local/ipp/print?waitjob=false;secret=s1;copies=2", "ipp://printer.local/ipp/print?waitjob=false;secret=***;copies=2"),
            ("ipp://printer.local/ipp/print#secret=frag", "ipp://printer.local/ipp/print#secret=***"),
            ("ipp://printer.local/ipp/print#section", "ipp://printer.local/ipp/print#section"),
            ("ipp://printer.local/ipp/print?", "ipp://printer.local/ipp/print?"),
            ("ipp://printer.local/p?a=1+bad_key!=2", "ipp://printer.local/p?a=1+bad_key!=2"),
            ("ipp://printer.local/p?flag+password=s3cr3t", "ipp://printer.local/p?flag+password=***"),
            ("ipp://printer.local/p?_=1", "ipp://printer.local/p?_=1"),
            ("/path?password=s3cr3t#token=t1", "/path?password=***#token=***"),
            ("?password=s3cr3t", "?password=***"),
            ("?justtok", "<redacted>"),
            ("#secret=1", "#secret=***"),
            ("password=s3cr3t", "password=***"),
            ("alice:s3cr3t@:631/p", "<redacted>"),
            ("", ""),
            ("ipp://", "ipp://"),
            ("ipp://alice:s3cr3t@printer.local/foo@[", "ipp://***@printer.local/foo@["),
            ("ipp://alice:s3cr3t", "ipp://<redacted>"),
            ("alice:s3cr3t@host/p", "***@host/p"),
            // CS-03: schemeless authority `//...` URIs routed through authority redaction.
            ("//alice:s3cr3t@print/ipp/print", "//***@print/ipp/print"),
            ("//alice@print/ipp/print", "//***@print/ipp/print"),
            ("//alice:pa/ss@print:631/ipp/print", "//***@print:631/ipp/print"),
            ("//print.local:631/ipp/print", "//print.local:631/ipp/print"),
            ("//print.local/ipp/print?password=secret", "//print.local/ipp/print?password=***"),
            ("//alice:s3cr3t@:631/p", "//<redacted>"),
            ("///user:pass@goodhost/p", "//***@goodhost/p"),
            ("//?password=s3cr3t", "//?password=***"),
            ("//", "//"),
            // LEG-02 / PO-05: non-alphanumeric query keys, aliases, and percent-encoded separators.
            ("ipp://h/p?password[]=s3cr3t&password.=s2&auth[password]=s3&password[0]=s4", "ipp://h/p?password[]=***&password.=***&auth[password]=***&password[0]=***"),
            ("ipp://h/p?password%5B%5D=s3cr3t&waitjob=false+password[]=s2", "ipp://h/p?password%5B%5D=***&waitjob=false+password[]=***"),
            ("ipp://h/p?pw=a&key=b&sig=c&signature=d&login=e&userinfo=f&hmac=g&oauth=h&creds=i", "ipp://h/p?pw=***&key=***&sig=***&signature=***&login=***&userinfo=***&hmac=***&oauth=***&creds=***"),
            ("ipp://h/p?user_pw=a&signing.key=b&x-amz-signature=c&waitjob=false", "ipp://h/p?user_pw=***&signing.key=***&x-amz-signature=***&waitjob=false"),
            ("ipp://h/p?password%3Ds3cr3t", "ipp://h/p?password%3D***"),
            ("ipp://h/p?foo=bar%26password%3Ds3cr3t", "ipp://h/p?foo=bar%26password%3D***"),
            ("ipp://h/p?password%3Ds3cr3t%26waitjob%3Dfalse", "ipp://h/p?password%3D***%26waitjob%3Dfalse"),
            ("ipp://h/p?password=abc%26def", "ipp://h/p?password=***"),
            ("ipp://h/p?password=abc%3D%3D", "ipp://h/p?password=***"),
            ("ipp://h/p?%70assword%3Ds3cr3t%26key%3D12345", "ipp://h/p?%70assword%3D***%26key%3D***"),
            ("ipp://h/p?waitjob=false%3Bsecret%3Ds1", "ipp://h/p?waitjob=false%3Bsecret%3D***"),
            ("ipp://h/p?redirect=https://h/p%3Ftoken%3Dsecret", "ipp://h/p?redirect=https://h/p%3Ftoken%3D***"),
            ("ipp://h/p?flag%2Bpassword%3Ds3cr3t", "ipp://h/p?flag%2Bpassword%3D***"),
            ("ipp://h/p#token%3Ds3cr3t", "ipp://h/p#token%3D***"),
            ("?password%3Ds3cr3t", "?password%3D***"),
            ("password%3Ds3cr3t", "password%3D***"),
            ("ipp://h/p?foo=bar%26baz", "ipp://h/p?foo=bar%26baz"),
        ];
        for (input, expected) in cases {
            let got = redact_uri(input);
            assert_eq!(got, expected, "input={input:?}");
        }

        // Conservative fallback on unparseable URIs with control chars/whitespace.
        for (input, forbidden, expected) in [
            (
                "ipp://alice:s3cr3t@host/p\r\nX: 1",
                "s3cr3t",
                "ipp://<redacted>",
            ),
            ("urn:bad\r\nsecret", "secret", "urn:<redacted>"),
            ("ipp:bad\r\nsecret", "secret", "ipp:<redacted>"),
            ("foo:bad\r\nsecret", "secret", "<redacted>"),
            (
                "ipp://bad host/ipp/print?password=s3cr3t",
                "s3cr3t",
                "ipp://<redacted>",
            ),
            (
                "ipp://alice:s3cr3t@:631/ipp/print",
                "s3cr3t",
                "ipp://<redacted>",
            ),
            ("ipp://alice:s3cr3t@[bad", "s3cr3t", "ipp://<redacted>"),
            ("://alice:s3cr3t@host/p", "s3cr3t", "<redacted>"),
            ("1bad://alice:s3cr3t@host/p", "s3cr3t", "<redacted>"),
            ("ipp:alice:s3cr3t", "s3cr3t", "ipp:<redacted>"),
            ("alice:s3cr3t", "s3cr3t", "<redacted>"),
        ] {
            let out = redact_uri(input);
            assert!(
                !out.contains(forbidden),
                "secret leaked for {input:?} -> {out:?}"
            );
            assert_eq!(out, expected, "input={input:?}");
        }
    }

    #[test]
    fn percent_codec_roundtrip() {
        let raw = "HP OfficeJet Pro 9010 (café)/100%";
        let enc = percent_encode(raw);
        assert!(!enc.contains(' '));
        assert!(!enc.contains('/'));
        assert_eq!(percent_decode(&enc), raw);
        // Invalid percent sequences preserved literally.
        assert_eq!(percent_decode("a%ZZb%2"), "a%ZZb%2");
        assert_eq!(percent_decode("%61%62%63%41%46"), "abcAF");
    }

    #[test]
    fn network_uri_parsing_and_rejection() {
        let u = NetworkUri::parse("ipps://alice:p%40ss@[::1]:631/ipp/print?waitjob=false", 631)
            .unwrap();
        assert_eq!(u.scheme, "ipps");
        assert_eq!(u.username.as_deref(), Some("alice"));
        assert_eq!(u.password.as_deref(), Some("p@ss"));
        assert_eq!(u.host, "::1");
        assert_eq!(u.port, 631);
        assert_eq!(u.path, "/ipp/print");
        assert_eq!(u.query.as_deref(), Some("waitjob=false"));
        assert_eq!(u.host_port(), "[::1]:631");
        assert_eq!(u.clean_uri(None), "ipps://[::1]:631/ipp/print");
        assert_eq!(u.clean_uri(Some("ipp")), "ipp://[::1]:631/ipp/print");

        // Default port & user-only userinfo & root path.
        let u2 = NetworkUri::parse("http://bob@printer.example", 80).unwrap();
        assert_eq!(u2.username.as_deref(), Some("bob"));
        assert_eq!(u2.password, None);
        assert_eq!(u2.host, "printer.example");
        assert_eq!(u2.port, 80);
        assert_eq!(u2.path, "/");

        // IPv6 with default port.
        let u3 = NetworkUri::parse("socket://[2001:db8::1]", 9100).unwrap();
        assert_eq!(u3.host, "2001:db8::1");
        assert_eq!(u3.port, 9100);
        assert_eq!(u3.host_port(), "[2001:db8::1]:9100");

        // Reject CRLF, NUL, port 0, bad brackets, unbracketed IPv6, empty host, bad scheme.
        for bad in [
            "ipp://host:631/ipp\r\nX-Inject: 1",
            "ipp://host\n/ipp",
            "ipp://host:0/ipp",
            "ipp://:631/ipp",
            "ipp://[::1:631/ipp",
            "ipp://::1/ipp",
            "ipp://[not-ipv6]/ipp",
            "ipp://host]/ipp",
            "ipp://host:abc/ipp",
            "ipp://host/bad path",
            "://host/ipp",
            "bad scheme://host/ipp",
            "ipp://host :631/ipp",
        ] {
            assert!(
                NetworkUri::parse(bad, 631).is_none(),
                "expected reject: {bad}"
            );
        }
        assert!(NetworkUri::parse("ipp://host/p", 0).is_none());

        // CS-07: Debug on Invocation and NetworkUri must redact credentials/secrets.
        let dbg_uri = format!("{u:?}");
        assert!(dbg_uri.contains("NetworkUri"));
        assert!(!dbg_uri.contains("alice"));
        assert!(!dbg_uri.contains("p@ss"));
        assert!(dbg_uri.contains("***"));
        assert!(dbg_uri.contains("waitjob=false"));

        let secret_q = NetworkUri::parse(
            "ipps://bob:MySecP@ss@printer.local/ipp?token=Tok99&waitjob=false",
            631,
        )
        .unwrap();
        let dbg_sq = format!("{secret_q:?}");
        assert!(!dbg_sq.contains("bob"));
        assert!(!dbg_sq.contains("MySecP@ss"));
        assert!(!dbg_sq.contains("Tok99"));
        assert!(dbg_sq.contains("token=***"));
        assert!(dbg_sq.contains("waitjob=false"));

        let inv_secret = Invocation {
            job_id: 7,
            user: "alice".into(),
            title: "t".into(),
            copies: 1,
            options: String::new(),
            file: None,
            device_uri: "ipps://alice:TopSecret99@printer.local/ipp/print?key=Key88".into(),
        };
        let dbg_inv = format!("{inv_secret:?}");
        assert!(dbg_inv.contains("Invocation"));
        assert!(!dbg_inv.contains("TopSecret99"));
        assert!(!dbg_inv.contains("Key88"));
        assert!(dbg_inv.contains("ipps://***@printer.local/ipp/print?key=***"));
    }

    #[test]
    fn ssrf_policy_blocks_metadata_and_controls_loopback() {
        let strict = SsrfPolicy::from_env_value(None);
        assert!(!strict.allow_loopback);
        let allow_lo = SsrfPolicy::from_env_value(Some("yes"));
        assert!(allow_lo.allow_loopback);
        assert!(SsrfPolicy::from_env_value(Some("1")).allow_loopback);
        assert!(SsrfPolicy::from_env_value(Some("true")).allow_loopback);
        assert!(SsrfPolicy::from_env_value(Some("on")).allow_loopback);
        assert!(!SsrfPolicy::from_env_value(Some("no")).allow_loopback);
        assert!(!SsrfPolicy::from_env_value(Some("false")).allow_loopback);
        assert!(!SsrfPolicy::from_env_value(Some("0")).allow_loopback);
        assert!(!SsrfPolicy::from_env_value(Some("off")).allow_loopback);
        assert!(!SsrfPolicy::from_env_value(Some("bogus")).allow_loopback);

        // Always blocked even with allow_loopback=true.
        for ip_str in [
            "169.254.169.254",
            "169.254.170.2",
            "100.100.100.200",
            "0.0.0.0",
            "0.0.0.1",
            "0.255.255.255",
            "255.255.255.255",
            "224.0.0.251",
            "::",
            "fd00:ec2::254",
            "fe80::1",
            "fe80::a9fe:a9fe",
            "ff02::fb",
            "::ffff:169.254.169.254",
            "::ffff:0.0.0.0",
            "::ffff:0.0.0.1",
            // LEG-01 / DN-01: IPv6-embedded IPv4 transition/legacy forms.
            "::0.0.0.2",
            "::127.0.0.1",
            "::10.0.0.1",
            "::169.254.169.254",
            "::ffff:0:7f00:1",
            "::ffff:0:a9fe:a9fe",
            "::ffff:0:c0a8:0101",
            "::ffff:0:0:1",
            "64:ff9b::127.0.0.1",
            "64:ff9b::10.0.0.1",
            "64:ff9b::169.254.169.254",
            "64:ff9b::100.64.0.1",
            "64:ff9b::0.0.0.1",
            "2002:7f00:0001::",
            "2002:a9fe:a9fe::",
            "2002:0a00:0001::",
            "2002:0000:0001::",
        ] {
            let ip: IpAddr = ip_str.parse().unwrap();
            assert!(strict.check_ip(ip).is_err(), "strict must block {ip_str}");
            assert!(
                allow_lo.check_ip(ip).is_err(),
                "allow_lo must block {ip_str}"
            );
        }

        // Loopback blocked by default, allowed with opt-in.
        for lo in ["127.0.0.1", "127.0.1.1", "::1", "::ffff:127.0.0.1"] {
            let ip: IpAddr = lo.parse().unwrap();
            assert!(strict.check_ip(ip).is_err(), "strict must block {lo}");
            assert!(allow_lo.check_ip(ip).is_ok(), "allow_lo must allow {lo}");
        }

        // Legitimate LAN, global, and public NAT64/6to4 printer IPs allowed by both.
        for ok in [
            "192.168.1.50",
            "10.20.30.40",
            "172.16.0.5",
            "fd12:3456::10",
            "2001:db8::5",
            "64:ff9b::198.51.100.1",
            "2002:c633:6401::1",
        ] {
            let ip: IpAddr = ok.parse().unwrap();
            assert!(strict.check_ip(ip).is_ok(), "strict must allow {ok}");
        }

        // Port 0 rejected.
        let addr0: SocketAddr = "192.168.1.50:0".parse().unwrap();
        assert!(strict.check_socket_addr(addr0).is_err());
        assert!(strict.resolve_checked("192.168.1.50", 0).is_err());
        assert!(strict.resolve_checked("", 631).is_err());
        assert!(strict.resolve_checked("bad\nhost", 631).is_err());
    }

    #[test]
    fn ssrf_connect_checked_loopback() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();

        let strict = SsrfPolicy {
            allow_loopback: false,
        };
        assert_eq!(
            strict
                .connect_checked("127.0.0.1", port, Duration::from_secs(1))
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );

        let allow = SsrfPolicy {
            allow_loopback: true,
        };
        let (stream, addr) = allow
            .connect_checked("127.0.0.1", port, Duration::from_secs(1))
            .unwrap();
        assert_eq!(addr.port(), port);
        drop(stream);
        drop(listener);
        // Hold `127.0.0.1:p` open so no concurrent test can reuse `p`, and
        // probe `127.0.0.2:p` (still loopback, no listener) so `connect_checked`
        // deterministically exercises the connection-error path.
        let guard = TcpListener::bind("127.0.0.1:0").unwrap();
        let dead_port = guard.local_addr().unwrap().port();
        assert!(allow
            .connect_checked("127.0.0.2", dead_port, Duration::from_secs(1))
            .is_err());
        drop(guard);
        let _ = SsrfPolicy::from_env();
    }

    #[test]
    fn char_device_validation() {
        // /dev/null is a real char device under /dev/.
        let f = open_char_device("/dev/null", true, true, true).unwrap();
        drop(f);

        // Traversal, control chars, non-canonical, and relative paths rejected.
        assert!(open_char_device("/dev/../etc/passwd", true, false, false).is_err());
        assert!(open_char_device("/dev/./null", true, false, false).is_err());
        assert!(open_char_device("/dev//null", true, false, false).is_err());
        assert!(open_char_device("/dev/null\nERROR: forged", true, false, false).is_err());
        assert!(open_char_device("dev/null", true, false, false).is_err());
        assert!(open_char_device("", true, false, false).is_err());
        assert!(open_char_device("/dev/null\0x", true, false, false).is_err());

        // Non-/dev regular file rejected.
        let dir = env::temp_dir().join(format!("pw-bc-dev-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let regular = dir.join("regular");
        std::fs::write(&regular, b"x").unwrap();
        assert!(open_char_device(&regular.to_string_lossy(), true, true, false).is_err());

        // Symlink outside /dev pointing to regular file or /dev/null rejected (no canonicalize!).
        #[cfg(unix)]
        {
            let link = dir.join("link");
            let _ = std::fs::remove_file(&link);
            std::os::unix::fs::symlink(&regular, &link).unwrap();
            assert!(open_char_device(&link.to_string_lossy(), true, true, false).is_err());

            let link_null = dir.join("link-null");
            let _ = std::fs::remove_file(&link_null);
            std::os::unix::fs::symlink("/dev/null", &link_null).unwrap();
            assert!(open_char_device(&link_null.to_string_lossy(), true, true, false).is_err());
        }

        // Prefix without trailing slash also works for custom prefixes.
        let ok = open_char_device_with_prefixes("/dev/null", &["/dev/null"], true, true, false);
        assert!(ok.is_ok());

        // /dev/shm regular file, symlink to /dev/null, AND FIFO must all be rejected before open.
        if Path::new("/dev/shm").is_dir() {
            let shm_file =
                Path::new("/dev/shm").join(format!("pw-bc-nonchr-{}", std::process::id()));
            if std::fs::write(&shm_file, b"test").is_ok() {
                let err =
                    open_char_device(&shm_file.to_string_lossy(), true, true, false).unwrap_err();
                assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
                let _ = std::fs::remove_file(&shm_file);
            }
            #[cfg(unix)]
            {
                let shm_sym =
                    Path::new("/dev/shm").join(format!("pw-bc-sym-{}", std::process::id()));
                let _ = std::fs::remove_file(&shm_sym);
                if std::os::unix::fs::symlink("/dev/null", &shm_sym).is_ok() {
                    let err = open_char_device(&shm_sym.to_string_lossy(), true, true, false)
                        .unwrap_err();
                    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
                    let _ = std::fs::remove_file(&shm_sym);
                }
            }
            let shm_fifo = Path::new("/dev/shm").join(format!("pw-bc-fifo-{}", std::process::id()));
            let _ = std::fs::remove_file(&shm_fifo);
            if std::process::Command::new("mkfifo")
                .arg(&shm_fifo)
                .status()
                .is_ok_and(|s| s.success())
            {
                let err =
                    open_char_device(&shm_fifo.to_string_lossy(), false, true, false).unwrap_err();
                assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
                let _ = std::fs::remove_file(&shm_fifo);
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn stderr_helpers_and_report_smoke() {
        let mut buf = Vec::new();
        emit_line(&mut buf, "STATE", "+connecting\r\nfake");
        let emitted = String::from_utf8(buf).unwrap();
        assert_eq!(emitted, "STATE: +connecting  fake\n");
        let mut log_buf = Vec::new();
        emit_log_line(
            &mut log_buf,
            "ERROR",
            format_args!("bad \"path\"\r\nINFO: forged\x07"),
        );
        let log_emitted = String::from_utf8(log_buf).unwrap();
        assert_eq!(log_emitted, "ERROR: bad \"path\"  INFO: forged\n");
        debug(format_args!("d"));
        info(format_args!("i"));
        warn(format_args!("w"));
        error(format_args!("e"));
        state("-connecting");
        page(1, 1);
        attr("auth-info-required", "username,password");
        report("network", "ipp", "Unknown", "IPP", None);
    }
}
