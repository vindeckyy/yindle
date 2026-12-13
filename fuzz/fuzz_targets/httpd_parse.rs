#![no_main]
//! Fuzz `httpd`: HTTP/1.1 & HTTP/1.0 request framing, anti-smuggling header
//! validation, `Transfer-Encoding: chunked` decoding (with trailers),
//! `serve_connection_with_precheck` + disk spooling, `Expect: 100-continue` / `417`,
//! RFC 2817 upgrade leftover-buffer handoff, `HostValidator` DNS-rebinding defense,
//! and response framing (`304`/`204`/`HEAD` + CRLF-injection defense).

use std::io;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::OnceLock;
use std::task::{Context, Poll};
use std::time::Duration;

use httpd::{
    is_valid_header_name, is_valid_header_value, read_body, reason_phrase,
    serve_connection_with_config, serve_connection_with_precheck, tls_upgrade_token, validate_host,
    Body, BodyPolicy, ConnectionOutcome, Headers, HostValidator, HttpVersion, Method,
    PrecheckDecision, PrefixedStream, Request, Response, ServerConfig, StatusCode,
};
use libfuzzer_sys::fuzz_target;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::runtime::{Builder, Runtime};

const MAX_FUZZ_BODY: usize = 16 * 1024;
const MAX_REQUESTS_PER_CONN: u32 = 16;
const SPOOL_THRESHOLD: usize = 64;
const MAX_CAPTURE_BYTES: usize = 32 * 1024;

fn runtime() -> &'static Runtime {
    static RT: OnceLock<Runtime> = OnceLock::new();
    RT.get_or_init(|| {
        Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("failed to build tokio current_thread runtime")
    })
}

fn fuzz_spool_dir() -> PathBuf {
    static DIR: OnceLock<PathBuf> = OnceLock::new();
    DIR.get_or_init(|| {
        let dir = std::env::temp_dir().join(format!("yindle-fuzz-httpd-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        dir
    })
    .clone()
}

/// Zero-overhead in-memory `AsyncRead + AsyncWrite` stream for fuzzing `httpd`.
struct MemStream<'a> {
    input: &'a [u8],
    pos: usize,
    chunk_size: usize,
    written: usize,
    capture: Vec<u8>,
}

impl<'a> MemStream<'a> {
    const fn new(input: &'a [u8], chunk_size: usize) -> Self {
        Self {
            input,
            pos: 0,
            chunk_size,
            written: 0,
            capture: Vec::new(),
        }
    }
}

impl AsyncRead for MemStream<'_> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pos >= self.input.len() {
            return Poll::Ready(Ok(()));
        }
        let rem = &self.input[self.pos..];
        let take = rem.len().min(buf.remaining()).min(self.chunk_size);
        buf.put_slice(&rem[..take]);
        self.pos += take;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for MemStream<'_> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.written = self.written.saturating_add(buf.len());
        if self.capture.len() < MAX_CAPTURE_BYTES {
            let take = (MAX_CAPTURE_BYTES - self.capture.len()).min(buf.len());
            self.capture.extend_from_slice(&buf[..take]);
        }
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

fn verify_no_body_response(status: StatusCode, headers: &Headers) {
    let mut resp = Response::with_body(status, "text/plain", b"must-not-appear".to_vec());
    resp.headers = headers.clone();
    resp.headers.set("Content-Length", "999");
    resp.headers.set("Transfer-Encoding", "chunked");
    let wire = resp.encode(false, true);
    let end = wire
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("encoded response must end headers with CRLFCRLF");
    let head = &wire[..end];
    let body = &wire[end + 4..];
    assert!(!head.contains(&0));
    assert!(body.is_empty(), "status {} must emit empty body", status.0);
    let head_lower = String::from_utf8_lossy(head).to_ascii_lowercase();
    assert!(
        !head_lower.contains("\r\ncontent-length:"),
        "status {} must omit Content-Length",
        status.0
    );
    assert!(
        !head_lower.contains("\r\ntransfer-encoding:"),
        "handler-supplied Transfer-Encoding must be stripped"
    );
}

fuzz_target!(|data: &[u8]| {
    // 1. Direct synchronous fuzzing of HostValidator, Headers, Method, and Response encoding.
    let text = String::from_utf8_lossy(data);
    let aliases = vec!["*.corp.example".to_string(), "alias.local".to_string()];
    let validator_allow = HostValidator::new(Some("print.example.com".into()), aliases.clone());
    let mut validator_no_lb = validator_allow.clone();
    validator_no_lb.allow_loopback = false;

    let allowed = validator_allow.is_allowed(&text);
    let _ = validator_no_lb.is_allowed(&text);
    let _ = validate_host(&text, Some("print.example.com"), &aliases);

    // Trimmed Host values with CTLs or URI authority/path delimiters must never be allowed.
    let trimmed = text.trim();
    if trimmed
        .bytes()
        .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'@' | b'/' | b'\\' | b'?' | b'#'))
    {
        assert!(!allowed);
    }

    let (hname, hval) = match text.split_once(':') {
        Some((k, v)) => (k, v),
        None => (text.as_ref(), text.as_ref()),
    };
    let mut hdrs = Headers::new();
    let set_res = hdrs.try_set(hname, hval);
    if hval.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
        assert!(set_res.is_err());
    }
    if set_res.is_ok() {
        assert!(is_valid_header_name(hname));
        assert!(is_valid_header_value(hval));
    }
    let _ = hdrs.try_push(hname, hval);
    hdrs.set(hname, hval);
    hdrs.push(hname, hval);
    hdrs.apply_security_headers();

    // Verify 304 Not Modified, 204 No Content, 100 Continue, and HEAD encoding invariants.
    verify_no_body_response(StatusCode::NOT_MODIFIED, &hdrs);
    verify_no_body_response(StatusCode::NO_CONTENT, &hdrs);
    verify_no_body_response(StatusCode::CONTINUE, &hdrs);

    let mut head_resp = Response::with_body(StatusCode::OK, "text/plain", b"hello".to_vec());
    head_resp.headers = hdrs.clone();
    let head_wire = head_resp.encode(true, true);
    let head_end = head_wire
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("HEAD response must terminate header block");
    assert!(!head_wire[..head_end].contains(&0));
    assert!(
        head_wire[head_end + 4..].is_empty(),
        "HEAD response must suppress message body"
    );
    assert!(
        String::from_utf8_lossy(&head_wire[..head_end + 2]).contains("\r\nContent-Length: 5\r\n"),
        "HEAD 200 response must report body length"
    );

    let mut resp = Response::status(StatusCode::OK);
    resp.headers = hdrs;
    let wire = resp.encode(false, true);
    if let Some(end) = wire.windows(4).position(|w| w == b"\r\n\r\n") {
        assert!(!wire[..end].contains(&0));
    }
    let _ = Method::parse(hname);
    let code = u16::from_be_bytes([
        data.first().copied().unwrap_or(0),
        data.get(1).copied().unwrap_or(0),
    ]);
    let _ = reason_phrase(code);

    // 2. Full HTTP/1.1 connection framing + chunked decoding over MemStream.
    // Exercise 1-byte and small partial reads only on short inputs to avoid O(N^2) fuzzing slowdowns.
    let chunk_size = if data.len() <= 512 {
        match data.last().copied().unwrap_or(0) % 4 {
            0 => 4096,
            1 => 1,
            2 => 7,
            _ => 64,
        }
    } else {
        4096
    };
    let use_host_validator = data.len() % 2 == 1;

    runtime().block_on(async {
        let cfg = ServerConfig {
            server_tokens: "CUPS/2.5 (fuzz)".into(),
            max_body: Some(MAX_FUZZ_BODY),
            spool_threshold: None,
            spool_dir: None,
            idle_timeout: Duration::from_secs(5),
            keep_alive: true,
            keep_alive_timeout: Duration::from_secs(5),
            header_timeout: Duration::from_secs(5),
            body_timeout: Duration::from_secs(5),
            write_timeout: Duration::from_secs(5),
            host_validator: if use_host_validator {
                Some(validator_allow.clone())
            } else {
                None
            },
        };

        let mut stream = MemStream::new(data, chunk_size);
        let mut handled = 0u32;
        let outcome = serve_connection_with_config(&mut stream, &cfg, |req| {
            handled += 1;
            assert!(req.body.byte_len() <= MAX_FUZZ_BODY as u64);
            assert!(req.headers.count("content-length") <= 1);
            assert!(
                !(req.headers.count("transfer-encoding") > 0
                    && req.headers.count("content-length") > 0)
            );
            if req.version == HttpVersion::V11 {
                assert_eq!(req.headers.count("host"), 1);
            }
            let _ = req.content_type();
            let _ = req.content_length();
            let _ = req.body.as_bytes();
            let _ = req.body.is_empty();

            if req.wants_tls_upgrade {
                return Response::switching_protocols_tls(tls_upgrade_token(use_host_validator));
            }
            let mut r = match req.uri.as_str() {
                "/not-modified" => Response::status(StatusCode::NOT_MODIFIED),
                "/no-content" => Response::status(StatusCode::NO_CONTENT),
                _ => Response::with_body(StatusCode::OK, "text/plain", b"ok".to_vec())
                    .with_security_headers(),
            };
            if handled >= MAX_REQUESTS_PER_CONN {
                r.headers.set("Connection", "close");
            }
            r
        })
        .await;

        if let Ok(ConnectionOutcome::UpgradeTls { leftover }) = outcome {
            let mut prefixed = PrefixedStream::new(leftover, MemStream::new(&[], 64));
            let _ = prefixed.remaining_prefix();
            let mut drained = Vec::new();
            let _ = prefixed.read_to_end(&mut drained).await;
            let _ = prefixed.into_inner();
        }

        // 3. Headers-first precheck + streaming disk spooling (`serve_connection_with_precheck`).
        let spool_cfg = ServerConfig {
            spool_threshold: Some(SPOOL_THRESHOLD),
            spool_dir: Some(fuzz_spool_dir()),
            host_validator: None,
            ..cfg.clone()
        };
        let mut spool_stream = MemStream::new(data, chunk_size);
        let mut pre_handled = 0u32;
        let _ = serve_connection_with_precheck(
            &mut spool_stream,
            &spool_cfg,
            |req| async move {
                if req.uri.starts_with("/deny") {
                    return PrecheckDecision::respond(Response::status(StatusCode::FORBIDDEN));
                }
                if req.wants_tls_upgrade {
                    return PrecheckDecision::respond(Response::switching_protocols_tls(
                        tls_upgrade_token(false),
                    ));
                }
                let cap = if req.headers.get("authorization").is_some() {
                    MAX_FUZZ_BODY
                } else {
                    MAX_FUZZ_BODY / 2
                };
                PrecheckDecision::allow(
                    req,
                    cap,
                    BodyPolicy {
                        max_body: Some(cap),
                        body_timeout: Some(Duration::from_secs(5)),
                        body_idle_timeout: Some(Duration::from_secs(2)),
                    },
                )
            },
            |req, cap| {
                pre_handled += 1;
                let stop = pre_handled >= MAX_REQUESTS_PER_CONN;
                async move {
                    assert!(req.body.byte_len() <= cap as u64);
                    if let Body::Spooled(sp) = &req.body {
                        assert!(sp.len() as usize > SPOOL_THRESHOLD);
                        let bytes = sp.read_all().expect("spooled body must be readable");
                        assert_eq!(bytes.len() as u64, sp.len());
                    }
                    let mut r = match req.uri.as_str() {
                        "/not-modified" => Response::status(StatusCode::NOT_MODIFIED),
                        "/no-content" => Response::status(StatusCode::NO_CONTENT),
                        _ => Response::with_body(StatusCode::OK, "text/plain", b"precheck".to_vec()),
                    };
                    if stop {
                        r.headers.set("Connection", "close");
                    }
                    r
                }
            },
        )
        .await;

        // 4. Synthesized HTTP/1.0 UntilEof body (requires Content-Type per HTTP-03)
        //    and Expect: 100-continue / 417 framing.
        let payload = &data[..data.len().min(1024)];
        let mut v10_req = Vec::with_capacity(64 + payload.len());
        v10_req.extend_from_slice(
            b"POST /v10 HTTP/1.0\r\nContent-Type: application/octet-stream\r\n\r\n",
        );
        v10_req.extend_from_slice(payload);
        let mut v10_stream = MemStream::new(&v10_req, chunk_size.max(16));
        let mut v10_seen = false;
        let _ = serve_connection_with_config(&mut v10_stream, &spool_cfg, |req| {
            v10_seen = true;
            assert_eq!(req.version, HttpVersion::V10);
            assert_eq!(req.body.byte_len() as usize, payload.len());
            Response::status(StatusCode::NO_CONTENT)
        })
        .await;
        assert!(v10_seen);

        // HTTP/1.0 POST without Content-Type or Content-Length must have zero-length body (HTTP-03).
        let mut v10_no_ct = Vec::with_capacity(32 + payload.len());
        v10_no_ct.extend_from_slice(b"POST /v10-no-ct HTTP/1.0\r\n\r\n");
        v10_no_ct.extend_from_slice(payload);
        let mut v10_no_ct_stream = MemStream::new(&v10_no_ct, chunk_size.max(16));
        let mut v10_no_ct_seen = false;
        let _ = serve_connection_with_config(&mut v10_no_ct_stream, &spool_cfg, |req| {
            v10_no_ct_seen = true;
            assert_eq!(req.version, HttpVersion::V10);
            assert_eq!(req.body.byte_len(), 0);
            Response::status(StatusCode::NO_CONTENT)
        })
        .await;
        assert!(v10_no_ct_seen);

        let mut exp_ok = format!(
            "POST /expect HTTP/1.1\r\nHost: localhost\r\nExpect: 100-continue\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            payload.len()
        )
        .into_bytes();
        exp_ok.extend_from_slice(payload);
        let mut exp_stream = MemStream::new(&exp_ok, chunk_size.max(16));
        let _ = serve_connection_with_config(&mut exp_stream, &spool_cfg, |req| {
            assert_eq!(req.body.byte_len() as usize, payload.len());
            Response::with_body(StatusCode::OK, "text/plain", b"done".to_vec())
        })
        .await;
        assert!(exp_stream
            .capture
            .starts_with(b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\n"));

        let exp_bad = b"POST /expect HTTP/1.1\r\nHost: localhost\r\nExpect: bogus-ext\r\nContent-Length: 0\r\n\r\n";
        let mut exp_bad_stream = MemStream::new(exp_bad, 64);
        let _ = serve_connection_with_config(&mut exp_bad_stream, &spool_cfg, |_| {
            panic!("handler must not run for unknown Expect token");
        })
        .await;
        assert!(exp_bad_stream.capture.starts_with(b"HTTP/1.1 417 "));

        // 5. Direct chunked body decoder fuzzing on raw bytes.
        let mut chunk_headers = Headers::new();
        chunk_headers.set("Host", "localhost");
        chunk_headers.set("Transfer-Encoding", "chunked");
        let mut chunk_req = Request {
            method: Method::Post,
            method_token: "POST".into(),
            uri: "/printers/fuzz".into(),
            version: HttpVersion::V11,
            headers: chunk_headers,
            body: Body::Empty,
            keep_alive: true,
            wants_tls_upgrade: false,
        };
        let mut prebuf = Vec::new();
        let mut chunk_stream = MemStream::new(data, chunk_size);
        if read_body(&mut chunk_stream, &mut prebuf, &mut chunk_req, 8 * 1024)
            .await
            .is_ok()
        {
            assert!(chunk_req.body.byte_len() <= 8 * 1024);
        }
    });
});
