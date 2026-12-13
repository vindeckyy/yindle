use std::fs;
use std::io::{self, Cursor};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use authn::{
    basic_challenge, bearer_challenge, parse as authn_parse, AuthBackend, Authenticator,
    Credentials, TokenVerifier, VerifiedIdentity,
};
use backend_common::{
    format_host_port, format_report, parse_env_bool, percent_decode as backend_percent_decode,
    percent_encode, redact_uri, sanitize_field, sanitize_token, validate_no_traversal, NetworkUri,
    SsrfPolicy,
};
use cups_config::FatalErrors;
use dnssd::{
    build_txt_record_for, default_urf, effective_pdl, format_ipp_uri, parse_dnssd_uri,
    parse_subtypes, pdl_from_mime_types, percent_decode as dnssd_percent_decode, service_matches,
    service_regtype, service_regtypes, ParsedDnssdUri, SharedPrinter,
};
use httpd::{
    is_valid_header_name, is_valid_header_value, read_body, reason_phrase,
    serve_connection_with_config, serve_connection_with_precheck, tls_upgrade_token, validate_host,
    Body, BodyPolicy, ConnectionOutcome, Headers, HostValidator, HttpVersion, Method,
    PrecheckDecision, PrefixedStream, Request, Response, ServerConfig, StatusCode,
};
use ipp_codec::DecodeLimits;
use mime_db::MimeDb;
use printer::{redact_device_uri, validate_device_uri, validate_printer_name, Registry};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::runtime::Builder;

fn read_corpus(name: &str) -> Vec<(String, Vec<u8>)> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("corpus")
        .join(name);
    let mut entries: Vec<_> = fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("corpus dir {} must exist: {e}", dir.display()))
        .map(|e| e.unwrap().path())
        .filter(|p| p.is_file())
        .collect();
    entries.sort();
    entries
        .into_iter()
        .map(|p| {
            let label = p.file_name().unwrap().to_string_lossy().into_owned();
            let bytes = fs::read(&p).unwrap();
            (label, bytes)
        })
        .collect()
}

// =========================================================================
// 1. ipp_decode (BUG-61 strict round-trip encode/decode assertions)
// =========================================================================

#[test]
fn ipp_decode_corpus_seeds_exercise_all_limit_tiers_and_strict_round_trip() {
    let seeds = read_corpus("ipp_decode");
    assert!(
        seeds.len() >= 10,
        "expected >= 10 ipp_decode seeds, found {}",
        seeds.len()
    );

    let tight = DecodeLimits {
        max_groups: 4,
        max_attributes: 8,
        max_values: 16,
        max_values_per_attribute: 8,
        max_string_len: 32,
        max_total_value_bytes: 64,
        max_collection_depth: 2,
    };
    let strict = DecodeLimits::strict();

    let mut tight_ok = 0usize;
    let mut strict_only_ok = 0usize;
    let mut rejected_all = 0usize;
    let mut saw_coercion_quirks = false;

    for (name, data) in &seeds {
        if name == "seed-coercion-quirks" {
            saw_coercion_quirks = true;
        }
        let tight_res = ipp_codec::decode_with_limits(data, &tight);
        let strict_res = ipp_codec::decode_with_limits(data, &strict);
        let default_res = ipp_codec::decode(data);

        if let Ok((m_t, c_t)) = &tight_res {
            tight_ok += 1;
            let (m_s, c_s) = strict_res
                .as_ref()
                .unwrap_or_else(|e| panic!("seed {name}: tight ok but strict failed: {e}"));
            assert_eq!(m_t, m_s, "seed {name}");
            assert_eq!(c_t, c_s, "seed {name}");
        } else if strict_res.is_ok() {
            strict_only_ok += 1;
        } else if default_res.is_err() {
            rejected_all += 1;
        }

        if let Ok((m_s, c_s)) = &strict_res {
            let (m_d, c_d) = default_res
                .as_ref()
                .unwrap_or_else(|e| panic!("seed {name}: strict ok but default failed: {e}"));
            assert_eq!(m_s, m_d, "seed {name}");
            assert_eq!(c_s, c_d, "seed {name}");

            let enc = ipp_codec::encode(m_s).unwrap_or_else(|e| {
                panic!("seed {name}: strict-decoded message failed encode: {e}")
            });
            let (m2, c2) = ipp_codec::decode_with_limits(&enc, &strict).unwrap_or_else(|e| {
                panic!("seed {name}: re-encoded message failed strict decode: {e}")
            });
            assert_eq!(
                c2,
                enc.len(),
                "seed {name}: strict round-trip length mismatch"
            );
            assert_eq!(&m2, m_s, "seed {name}: strict round-trip value mismatch");
        }

        if let Ok((m_d, c_d)) = &default_res {
            assert!(*c_d <= data.len(), "seed {name}");
            let enc = ipp_codec::encode(m_d).unwrap_or_else(|e| {
                panic!("seed {name}: default-decoded message failed encode: {e}")
            });
            let (m2, c2) = ipp_codec::decode(&enc).unwrap_or_else(|e| {
                panic!("seed {name}: re-encoded message failed default decode: {e}")
            });
            assert_eq!(
                c2,
                enc.len(),
                "seed {name}: default round-trip length mismatch"
            );
            assert_eq!(&m2, m_d, "seed {name}: default round-trip value mismatch");
        }
    }

    assert!(saw_coercion_quirks, "seed-coercion-quirks missing");
    assert!(
        tight_ok >= 1,
        "at least one seed must decode under tight limits"
    );
    assert!(
        strict_only_ok >= 3,
        "limit-mutant seeds must distinguish tight vs strict limits (got {strict_only_ok})"
    );
    assert!(
        rejected_all >= 2,
        "malformed/overflow seeds must fail cleanly across all tiers (got {rejected_all})"
    );
}

// =========================================================================
// 2. mime_db (BUG-107 split rules/payload + regression seeds)
// =========================================================================

fn exercise_mime_db(types_slice: &[u8], convs_slice: &[u8], payload_slice: &[u8]) -> MimeDb {
    let mut db = MimeDb::default();
    let _ = db.load_types_reader(types_slice);
    let _ = db.load_convs_reader(convs_slice);
    db.sort_types();
    let _ = db.detect("doc", payload_slice);
    let fname = String::from_utf8_lossy(&payload_slice[..payload_slice.len().min(64)]);
    let _ = db.detect(&fname, payload_slice);
    let names: Vec<String> = db
        .convs
        .iter()
        .flat_map(|c| [c.src.clone(), c.dst.clone()])
        .take(8)
        .collect();
    for s in &names {
        let _ = db.get(s);
        for d in &names {
            let _ = db.filter_chain(s, d, 0);
            let _ = db.filter_chain(s, d, 100);
        }
    }
    db
}

#[test]
fn mime_db_corpus_including_prior_crash_and_oom_inputs_never_fail() {
    let seeds = read_corpus("mime_db");
    assert!(!seeds.is_empty());
    let mut saw_5bc3 = false;
    let mut saw_74ae = false;
    let mut saw_split = false;

    for (name, data) in &seeds {
        if name.contains("5bc34899") {
            saw_5bc3 = true;
        }
        if name.contains("74ae825a") {
            saw_74ae = true;
        }

        match data.iter().position(|&b| b == 0) {
            Some(p1) => {
                let rest = &data[p1 + 1..];
                match rest.iter().position(|&b| b == 0) {
                    Some(p2) => {
                        let payload = &rest[p2 + 1..];
                        let db = exercise_mime_db(&data[..p1], &rest[..p2], payload);
                        if name == "seed-split-rules-payload" {
                            saw_split = true;
                            assert_eq!(
                                db.detect("doc", payload)
                                    .map(mime_db::Type::name)
                                    .as_deref(),
                                Some("application/pdf")
                            );
                            assert!(
                                db.filter_chain("text/plain", "application/vnd.cups-raster", 100)
                                    .is_none(),
                                "cost 116 chain must be pruned under max_cost=100"
                            );
                            let chain =
                                db.filter_chain("text/plain", "application/vnd.cups-raster", 200);
                            assert_eq!(
                                chain.map(|c| c.len()),
                                Some(2),
                                "expected 2-step text->pdf->raster chain"
                            );
                        }
                    }
                    None => {
                        let _ = exercise_mime_db(&data[..p1], &data[..p1], rest);
                    }
                }
            }
            None => {
                let mid = data.len() / 2;
                let _ = exercise_mime_db(&data[..mid], &data[..mid], &data[mid..]);
                let _ = exercise_mime_db(data, data, &data[mid..]);
            }
        }
    }

    assert!(saw_5bc3, "regression seed for 5bc34899 missing");
    assert!(saw_74ae, "regression seed for 74ae825a missing");
    assert!(saw_split, "seed-split-rules-payload missing");
}

// =========================================================================
// 3. config_lexer (BUG-62 no-DNS parsers + FatalErrors::NONE + audit_readers_no_dns)
// =========================================================================

#[test]
fn config_lexer_corpus_runs_no_dns_parsers_and_auditor() {
    let seeds = read_corpus("config_lexer");
    assert!(
        seeds.len() >= 4,
        "expected >= 4 config_lexer seeds, found {}",
        seeds.len()
    );

    let start = Instant::now();
    let mut saw_no_dns_seed = false;
    let mut saw_policy_recovery = false;

    for (name, data) in &seeds {
        for line in cups_config::conf_lines(data.as_slice()) {
            let _ = line;
        }
        let (cupsd_strict, _diags_strict) =
            cups_config::parse_cupsd_conf_no_dns(Cursor::new(data), name);
        let (cupsd_nonfatal, _diags_nonfatal) = cups_config::parse_cupsd_conf_with_resolver(
            Cursor::new(data),
            name,
            FatalErrors::NONE,
            &cups_config::no_dns_resolver,
        );
        let (files, _fatal, _fdiags) =
            cups_config::parse_cups_files_conf(Cursor::new(data), name, "/tmp");

        if name == "seed-listen-hostname-no-dns" {
            saw_no_dns_seed = true;
        }
        if name == "seed-policy-limit-recovery" {
            saw_policy_recovery = true;
            assert!(
                cupsd_nonfatal
                    .policies
                    .iter()
                    .any(|p| p.name.eq_ignore_ascii_case("custom")),
                "FatalErrors::NONE must continue parsing <Policy custom> after unknown directive"
            );
        }

        for cupsd in [cupsd_strict, cupsd_nonfatal] {
            let report = cups_config::audit_config(&cups_config::Config {
                cupsd,
                files: files.clone(),
            });
            let _ = report.has_errors();
            let _ = report.has_warnings();
            let _ = report.has_high_findings();
            let _ = report.summary();
        }

        let (cupsd_bytes, files_bytes) = match data.iter().position(|&b| b == 0) {
            Some(pos) => (&data[..pos], &data[pos + 1..]),
            None => (data.as_slice(), data.as_slice()),
        };
        let (_cfg, reader_report) = cups_config::audit_readers_no_dns(
            Cursor::new(cupsd_bytes),
            "cupsd.conf",
            Some((Cursor::new(files_bytes), "cups-files.conf")),
            "/tmp",
        );
        let _ = reader_report.has_errors();
        let _ = reader_report.has_warnings();
        let _ = reader_report.has_high_findings();
        let _ = reader_report.summary();

        if let Ok(text) = std::str::from_utf8(data) {
            let _ = cups_config::is_prohibited_env(text);
            let _ = cups_config::is_valid_env_name(text);
        }
    }

    assert!(saw_no_dns_seed, "seed-listen-hostname-no-dns missing");
    assert!(saw_policy_recovery, "seed-policy-limit-recovery missing");
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "no-DNS config_lexer corpus should complete without DNS stalls (took {:?})",
        start.elapsed()
    );
}

// =========================================================================
// 4. printers_conf (BUG-107 new corpus + round-trip & URI invariants)
// =========================================================================

#[test]
fn printers_conf_corpus_round_trips_and_validates() {
    let seeds = read_corpus("printers_conf");
    assert!(
        seeds.len() >= 4,
        "expected >= 4 printers_conf seeds, found {}",
        seeds.len()
    );

    let mut saw_basic = false;
    let mut saw_class = false;
    let mut saw_creds = false;

    for (name, data) in &seeds {
        let mut reg = Registry::default();
        let _ = reg.load_printers_conf(data.as_slice());
        let _ = reg.load_classes_conf(data.as_slice());

        if name == "seed-printer-basic" {
            saw_basic = true;
            assert!(
                reg.find("laser").is_some(),
                "seed-printer-basic must load laser"
            );
        }
        if name == "seed-class-and-csv" {
            saw_class = true;
            // Circular class references must terminate cleanly without panic/loop.
            assert!(reg.resolve_class_member("loop-a").is_none());
        }
        if name == "seed-file-uri-and-creds" {
            saw_creds = true;
            if let Some(p) = reg.find("cred-queue") {
                let redacted = redact_device_uri(&p.device_uri);
                assert!(!redacted.contains("s3cr3tPass"));
            }
        }

        for pname in reg.printers.keys().take(8) {
            let _ = reg.resolve_class_member(pname);
        }

        let out_printers = reg.save_printers_conf();
        let out_classes = reg.save_classes_conf();

        let mut reg2 = Registry::default();
        let _ = reg2.load_printers_conf(&out_printers[..]);
        let _ = reg2.load_classes_conf(&out_classes[..]);

        let text = String::from_utf8_lossy(data);
        let _ = validate_printer_name(&text);
        let res_no_file = validate_device_uri(&text, false);
        if text.len() >= 5 && text.as_bytes()[..5].eq_ignore_ascii_case(b"file:") {
            assert!(res_no_file.is_err());
        }
        let _ = validate_device_uri(&text, true);
        let _ = redact_device_uri(&text);
        let _ = reg.validate_dest(&text);
        let _ = reg.find(&text);
    }

    assert!(saw_basic, "seed-printer-basic missing");
    assert!(saw_class, "seed-class-and-csv missing");
    assert!(saw_creds, "seed-file-uri-and-creds missing");
}

// =========================================================================
// 5. httpd_parse (BUG-107 precheck, spooling, HTTP/1.0 UntilEof, Expect, 304/204/HEAD)
// =========================================================================

struct SmokeMemStream<'a> {
    input: &'a [u8],
    pos: usize,
    chunk_size: usize,
    capture: Vec<u8>,
}

impl<'a> SmokeMemStream<'a> {
    const fn new(input: &'a [u8], chunk_size: usize) -> Self {
        Self {
            input,
            pos: 0,
            chunk_size,
            capture: Vec::new(),
        }
    }
}

impl AsyncRead for SmokeMemStream<'_> {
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

impl AsyncWrite for SmokeMemStream<'_> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.capture.len() < 32 * 1024 {
            let take = (32 * 1024 - self.capture.len()).min(buf.len());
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

fn assert_no_body_status_wire(status: StatusCode, headers: &Headers) {
    let mut resp = Response::with_body(status, "text/plain", b"must-not-appear".to_vec());
    resp.headers = headers.clone();
    resp.headers.set("Content-Length", "999");
    resp.headers.set("Transfer-Encoding", "chunked");
    let wire = resp.encode(false, true);
    let end = wire
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("encoded response must end headers with CRLFCRLF");
    assert!(!wire[..end].contains(&0));
    assert!(wire[end + 4..].is_empty());
    let head_lower = String::from_utf8_lossy(&wire[..end]).to_ascii_lowercase();
    assert!(!head_lower.contains("\r\ncontent-length:"));
    assert!(!head_lower.contains("\r\ntransfer-encoding:"));
}

#[test]
fn httpd_parse_corpus_exercises_precheck_spooling_expect_and_no_body_statuses() {
    let seeds = read_corpus("httpd_parse");
    assert!(
        seeds.len() >= 8,
        "expected >= 8 httpd_parse seeds, found {}",
        seeds.len()
    );

    let rt = Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("tokio current_thread runtime");

    let spool_dir =
        std::env::temp_dir().join(format!("yindle-corpus-smoke-httpd-{}", std::process::id()));
    let _ = fs::remove_dir_all(&spool_dir);
    fs::create_dir_all(&spool_dir).expect("create spool dir");

    let aliases = vec!["*.corp.example".to_string(), "alias.local".to_string()];
    let validator_allow = HostValidator::new(Some("print.example.com".into()), aliases.clone());

    let mut saw_spooled = false;
    let mut saw_100_continue = false;
    let mut saw_417 = false;
    let mut saw_http10 = false;
    let mut saw_head = false;
    let mut saw_precheck_deny = false;

    for (name, data) in &seeds {
        let text = String::from_utf8_lossy(data);
        let allowed = validator_allow.is_allowed(&text);
        let _ = validate_host(&text, Some("print.example.com"), &aliases);
        let trimmed = text.trim();
        if trimmed
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'@' | b'/' | b'\\' | b'?' | b'#'))
        {
            assert!(!allowed, "seed {name}");
        }

        let (hname, hval) = match text.split_once(':') {
            Some((k, v)) => (k, v),
            None => (text.as_ref(), text.as_ref()),
        };
        let mut hdrs = Headers::new();
        let set_res = hdrs.try_set(hname, hval);
        if hval.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
            assert!(set_res.is_err(), "seed {name}");
        }
        if set_res.is_ok() {
            assert!(is_valid_header_name(hname));
            assert!(is_valid_header_value(hval));
        }
        hdrs.apply_security_headers();

        assert_no_body_status_wire(StatusCode::NOT_MODIFIED, &hdrs);
        assert_no_body_status_wire(StatusCode::NO_CONTENT, &hdrs);
        assert_no_body_status_wire(StatusCode::CONTINUE, &hdrs);

        let mut head_resp = Response::with_body(StatusCode::OK, "text/plain", b"hello".to_vec());
        head_resp.headers = hdrs.clone();
        let head_wire = head_resp.encode(true, true);
        let head_end = head_wire.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        assert!(head_wire[head_end + 4..].is_empty());
        assert!(String::from_utf8_lossy(&head_wire[..head_end + 2])
            .contains("\r\nContent-Length: 5\r\n"));

        let _ = Method::parse(hname);
        let code = u16::from_be_bytes([
            data.first().copied().unwrap_or(0),
            data.get(1).copied().unwrap_or(0),
        ]);
        let _ = reason_phrase(code);

        rt.block_on(async {
            let cfg = ServerConfig {
                server_tokens: "CUPS/2.5 (smoke)".into(),
                max_body: Some(16 * 1024),
                spool_threshold: Some(64),
                spool_dir: Some(spool_dir.clone()),
                idle_timeout: Duration::from_secs(5),
                keep_alive: true,
                keep_alive_timeout: Duration::from_secs(5),
                header_timeout: Duration::from_secs(5),
                body_timeout: Duration::from_secs(5),
                write_timeout: Duration::from_secs(5),
                host_validator: Some(validator_allow.clone()),
            };

            let mut stream = SmokeMemStream::new(data, 13);
            let outcome = serve_connection_with_config(&mut stream, &cfg, |req| {
                assert!(req.body.byte_len() <= 16 * 1024);
                assert!(req.headers.count("content-length") <= 1);
                assert!(
                    !(req.headers.count("transfer-encoding") > 0
                        && req.headers.count("content-length") > 0)
                );
                if req.version == HttpVersion::V11 {
                    assert_eq!(req.headers.count("host"), 1);
                }
                if req.version == HttpVersion::V10 {
                    saw_http10 = true;
                }
                if req.method == Method::Head {
                    saw_head = true;
                }
                if req.wants_tls_upgrade {
                    return Response::switching_protocols_tls(tls_upgrade_token(false));
                }
                match req.uri.as_str() {
                    "/not-modified" => Response::status(StatusCode::NOT_MODIFIED),
                    "/no-content" => Response::status(StatusCode::NO_CONTENT),
                    _ => Response::with_body(StatusCode::OK, "text/plain", b"ok".to_vec())
                        .with_security_headers(),
                }
            })
            .await;

            if let Ok(ConnectionOutcome::UpgradeTls { leftover }) = outcome {
                let mut prefixed = PrefixedStream::new(leftover, SmokeMemStream::new(&[], 64));
                let _ = prefixed.remaining_prefix();
                let mut drained = Vec::new();
                let _ = prefixed.read_to_end(&mut drained).await;
                let _ = prefixed.into_inner();
            }

            if stream.capture.starts_with(b"HTTP/1.1 100 Continue\r\n\r\n") {
                saw_100_continue = true;
            }
            if stream.capture.starts_with(b"HTTP/1.1 417 ") {
                saw_417 = true;
            }

            let pre_cfg = ServerConfig {
                host_validator: None,
                ..cfg.clone()
            };
            let mut pre_stream = SmokeMemStream::new(data, 17);
            let mut pre_saw_http10 = false;
            let _ = serve_connection_with_precheck(
                &mut pre_stream,
                &pre_cfg,
                |req| async move {
                    if req.uri.starts_with("/deny") {
                        return PrecheckDecision::respond(Response::status(StatusCode::FORBIDDEN));
                    }
                    if req.wants_tls_upgrade {
                        return PrecheckDecision::respond(Response::switching_protocols_tls(
                            tls_upgrade_token(true),
                        ));
                    }
                    PrecheckDecision::allow(
                        req,
                        8 * 1024usize,
                        BodyPolicy {
                            max_body: Some(8 * 1024),
                            body_timeout: Some(Duration::from_secs(5)),
                            body_idle_timeout: Some(Duration::from_secs(2)),
                        },
                    )
                },
                |req, cap| {
                    if req.version == HttpVersion::V10 && !req.body.is_empty() {
                        pre_saw_http10 = true;
                    }
                    async move {
                        assert!(req.body.byte_len() <= cap as u64);
                        if let Body::Spooled(sp) = &req.body {
                            assert!(sp.len() > 64);
                            let bytes = sp.read_all().expect("spooled body must be readable");
                            assert_eq!(bytes.len() as u64, sp.len());
                        }
                        match req.uri.as_str() {
                            "/not-modified" => Response::status(StatusCode::NOT_MODIFIED),
                            "/no-content" => Response::status(StatusCode::NO_CONTENT),
                            _ => Response::with_body(StatusCode::OK, "text/plain", b"pre".to_vec()),
                        }
                    }
                },
            )
            .await;

            if pre_saw_http10 {
                saw_http10 = true;
            }

            if pre_stream
                .capture
                .windows(16)
                .any(|w| w == b"HTTP/1.1 403 For")
            {
                saw_precheck_deny = true;
            }

            // Verify spooling directly on seed-expect-100-continue (128-byte body > 64 threshold).
            if name == "seed-expect-100-continue" {
                let mut sp_stream = SmokeMemStream::new(data, 64);
                let _ = serve_connection_with_precheck(
                    &mut sp_stream,
                    &pre_cfg,
                    |req| async move { PrecheckDecision::continue_default(req) },
                    |req, ()| {
                        let is_spooled = matches!(req.body, Body::Spooled(_));
                        async move {
                            if is_spooled {
                                Response::with_body(
                                    StatusCode::OK,
                                    "text/plain",
                                    b"spooled".to_vec(),
                                )
                            } else {
                                Response::status(StatusCode::INTERNAL)
                            }
                        }
                    },
                )
                .await;
                if sp_stream.capture.windows(7).any(|w| w == b"spooled") {
                    saw_spooled = true;
                }
            }

            // Direct chunked decoder exercise.
            let mut chunk_headers = Headers::new();
            chunk_headers.set("Host", "localhost");
            chunk_headers.set("Transfer-Encoding", "chunked");
            let mut chunk_req = Request {
                method: Method::Post,
                method_token: "POST".into(),
                uri: "/printers/smoke".into(),
                version: HttpVersion::V11,
                headers: chunk_headers,
                body: Body::Empty,
                keep_alive: true,
                wants_tls_upgrade: false,
            };
            let mut prebuf = Vec::new();
            let mut chunk_stream = SmokeMemStream::new(data, 19);
            if read_body(&mut chunk_stream, &mut prebuf, &mut chunk_req, 8 * 1024)
                .await
                .is_ok()
            {
                assert!(chunk_req.body.byte_len() <= 8 * 1024);
            }
        });
    }

    let _ = fs::remove_dir_all(&spool_dir);

    assert!(saw_spooled, "expected disk-spooled body exercise");
    assert!(saw_100_continue, "expected Expect: 100-continue exercise");
    assert!(saw_417, "expected unknown Expect -> 417 exercise");
    assert!(saw_http10, "expected HTTP/1.0 UntilEof exercise");
    assert!(saw_head, "expected HEAD exercise");
    assert!(
        saw_precheck_deny,
        "expected PrecheckDecision::Respond exercise"
    );
}

// =========================================================================
// 6. authn_parse (BUG-107 corpus replay)
// =========================================================================

struct SmokeTokenVerifier;

impl TokenVerifier for SmokeTokenVerifier {
    fn verify_bearer(&self, token: &str) -> Option<VerifiedIdentity> {
        if token.len().is_multiple_of(2) {
            Some(VerifiedIdentity {
                user: "svc-smoke".into(),
                groups: vec!["lpadmin".into()],
            })
        } else {
            None
        }
    }
}

fn assert_valid_quoted_inner(inner: &str) {
    assert!(!inner.bytes().any(|b| b < 0x20 || b == 0x7f));
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            let escaped = chars.next().expect("dangling backslash in quoted-string");
            assert!(escaped == '\\' || escaped == '"');
        } else {
            assert_ne!(c, '"', "unescaped quote in challenge parameter");
        }
    }
}

fn check_authn_creds(creds: &Credentials, auth: &Authenticator) {
    if creds.scheme.eq_ignore_ascii_case("basic") {
        assert!(!creds.user.contains('\0'));
        assert!(!creds.secret.contains('\0'));
    } else {
        let _ = auth.authenticate(creds);
    }
    let dbg = format!("{creds:?}");
    assert!(dbg.contains("[REDACTED]"));
}

#[test]
fn authn_parse_corpus_enforces_redaction_and_challenge_escaping() {
    let seeds = read_corpus("authn_parse");
    assert!(!seeds.is_empty());

    let auth = Authenticator::new(AuthBackend::ShadowOnly)
        .with_token_verifier(Arc::new(SmokeTokenVerifier));

    for (_name, data) in &seeds {
        let text = String::from_utf8_lossy(data);
        if let Some(creds) = authn_parse(&text) {
            check_authn_creds(&creds, &auth);
        }
        if let Some(creds) = authn_parse(&format!("Basic {text}")) {
            check_authn_creds(&creds, &auth);
        }
        if let Some(creds) = authn_parse(&format!("Bearer {text}")) {
            check_authn_creds(&creds, &auth);
        }

        const SENTINEL: &str = "PW_SMOKE_SECRET_SENTINEL_9f8e7d6c";
        if !text.contains(SENTINEL) {
            let synthetic = Credentials {
                scheme: text.to_string(),
                user: text.to_string(),
                secret: SENTINEL.to_string(),
            };
            let dbg = format!("{synthetic:?}");
            assert!(dbg.contains("[REDACTED]"));
            assert!(!dbg.contains(SENTINEL));
        }

        let basic_chal = basic_challenge(&text);
        assert!(basic_chal.starts_with("Basic realm=\"") && basic_chal.ends_with('"'));
        assert_valid_quoted_inner(&basic_chal["Basic realm=\"".len()..basic_chal.len() - 1]);

        let bearer_only = bearer_challenge(&text, None);
        assert!(bearer_only.starts_with("Bearer realm=\"") && bearer_only.ends_with('"'));
        assert_valid_quoted_inner(&bearer_only["Bearer realm=\"".len()..bearer_only.len() - 1]);

        let (realm, scope) = match text.split_once('\0') {
            Some((r, s)) => (r, s),
            None => (text.as_ref(), text.as_ref()),
        };
        let bearer_scoped = bearer_challenge(realm, Some(scope));
        assert!(bearer_scoped.starts_with("Bearer realm=\""));
        assert!(!bearer_scoped.bytes().any(|b| b < 0x20 || b == 0x7f));
    }
}

// =========================================================================
// 7. backend_uri (BUG-107 corpus replay)
// =========================================================================

#[test]
fn backend_uri_corpus_enforces_ssrf_and_redaction_invariants() {
    let seeds = read_corpus("backend_uri");
    assert!(!seeds.is_empty());

    let strict_ssrf = SsrfPolicy {
        allow_loopback: false,
    };
    let loopback_ssrf = SsrfPolicy {
        allow_loopback: true,
    };

    for (_name, data) in &seeds {
        let text = String::from_utf8_lossy(data);
        assert!(NetworkUri::parse(&text, 0).is_none());
        if let Some(parsed) = NetworkUri::parse(&text, 631) {
            assert!(parsed.port > 0);
            assert!(!parsed.scheme.is_empty());
            assert!(!parsed.host.is_empty());
            assert!(parsed.path.starts_with('/'));
            assert!(!parsed
                .host
                .bytes()
                .any(|b| b < 0x20 || b == 0x7f || b.is_ascii_whitespace()));
            let _ = parsed.host_port();
            let clean = parsed.clean_uri(None);
            assert!(clean.starts_with(&format!("{}://", parsed.scheme)));
            let _ = parsed.clean_uri(Some("ipps"));
        }

        let _ = NetworkUri::parse(&format!("ipp://{text}"), 631);
        let _ = redact_uri(&text);

        const SECRET: &str = "s3cr3tP4ssW0rd";
        let safe_path = sanitize_token(&text);
        if !safe_path.contains(SECRET) {
            let cred_uri = format!("ipp://alice:{SECRET}@printer.example.com/{safe_path}");
            let redacted = redact_uri(&cred_uri);
            assert!(!redacted.contains(SECRET));
            assert!(redacted.starts_with("ipp://***@"));

            let schemeless_uri = format!("//alice:{SECRET}@printer.example.com/{safe_path}");
            let redacted_sl = redact_uri(&schemeless_uri);
            assert!(!redacted_sl.contains(SECRET));
            assert!(redacted_sl.starts_with("//***@"));

            if let Some(nu) = NetworkUri::parse(&cred_uri, 631) {
                assert!(!format!("{nu:?}").contains(SECRET));
            }
        }

        let _ = backend_percent_decode(&text);
        let encoded = percent_encode(&text);
        assert_eq!(backend_percent_decode(&encoded), text);

        let field = sanitize_field(&text);
        assert!(!field.contains('"'));
        assert!(!field.chars().any(char::is_control));

        let token = sanitize_token(&text);
        assert!(!token.contains('"'));
        assert!(!token.chars().any(|c| c.is_control() || c.is_whitespace()));

        if let Some(line) = format_report(&text, &text, &text, &text, Some(&text)) {
            assert!(!line.contains('\r') && !line.contains('\n'));
        }

        let _ = parse_env_bool(Some(&text));
        let _ = format_host_port(&text, 631);
        let trav_res = validate_no_traversal(&text);
        if text.contains('\0') {
            assert!(trav_res.is_err());
        }

        let _ = SsrfPolicy::from_env_value(Some(&text));
        let port = u16::from_be_bytes([
            data.first().copied().unwrap_or(0),
            data.get(1).copied().unwrap_or(0),
        ]);

        if data.len() >= 4 {
            let v4 = Ipv4Addr::new(data[0], data[1], data[2], data[3]);
            let ip4 = IpAddr::V4(v4);
            let mapped = IpAddr::V6(v4.to_ipv6_mapped());
            assert_eq!(
                strict_ssrf.check_ip(ip4).is_ok(),
                strict_ssrf.check_ip(mapped).is_ok()
            );
            assert_eq!(
                loopback_ssrf.check_ip(ip4).is_ok(),
                loopback_ssrf.check_ip(mapped).is_ok()
            );
            assert!(strict_ssrf
                .check_socket_addr(SocketAddr::new(ip4, 0))
                .is_err());
            let _ = strict_ssrf.check_socket_addr(SocketAddr::new(ip4, port));
        }
        if data.len() >= 16 {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&data[..16]);
            let ip6 = IpAddr::V6(Ipv6Addr::from(octets));
            let _ = strict_ssrf.check_ip(ip6);
            assert!(strict_ssrf
                .check_socket_addr(SocketAddr::new(ip6, 0))
                .is_err());
        }
        if let Ok(ip) = text.trim().parse::<IpAddr>() {
            let _ = strict_ssrf.check_ip(ip);
            let _ = loopback_ssrf.check_ip(ip);
        }
        if let Ok(sa) = text.trim().parse::<SocketAddr>() {
            let _ = strict_ssrf.check_socket_addr(sa);
            let _ = loopback_ssrf.check_socket_addr(sa);
        }
    }
}

// =========================================================================
// 8. dnssd_uri (BUG-107 + #24 wide-area service_type(), percent_decode, format_ipp_uri)
// =========================================================================

fn verify_dnssd_parsed(parsed: &ParsedDnssdUri, fuzz_fullname: &str, fuzz_uuid: &str) {
    assert!(!parsed.instance.is_empty());
    assert!(parsed.regtype == "_ipp._tcp.local." || parsed.regtype == "_ipps._tcp.local.");
    assert_eq!(parsed.secure, parsed.regtype == "_ipps._tcp.local.");
    assert!(!parsed.domain.is_empty() && parsed.domain.ends_with('.'));
    if let Some(rp) = &parsed.resource_path {
        assert!(!rp.is_empty() && !rp.starts_with('/'));
    }

    let service_type = parsed.service_type();
    assert!(service_type.ends_with(&parsed.domain));
    let exact_fullname = format!("{}.{}", parsed.instance, service_type);
    match &parsed.uuid {
        None => {
            assert!(service_matches(parsed, &exact_fullname, None));
        }
        Some(u) => {
            assert!(!service_matches(parsed, &exact_fullname, None));
            if !(u.len() >= 9 && u.as_bytes()[..9].eq_ignore_ascii_case(b"urn:uuid:")) {
                assert!(service_matches(parsed, &exact_fullname, Some(u)));
                let urn = format!("urn:uuid:{u}");
                assert!(service_matches(parsed, &exact_fullname, Some(&urn)));
            }
        }
    }

    let _ = service_matches(parsed, fuzz_fullname, None);
    let _ = service_matches(parsed, fuzz_fullname, Some(fuzz_uuid));
}

#[test]
fn dnssd_uri_corpus_enforces_wide_area_percent_decode_and_format_ipp_uri() {
    let seeds = read_corpus("dnssd_uri");
    assert!(
        seeds.len() >= 3,
        "expected >= 3 dnssd_uri seeds, found {}",
        seeds.len()
    );

    let mut saw_wide_area = false;

    for (name, data) in &seeds {
        let text = String::from_utf8_lossy(data);
        let decoded = dnssd_percent_decode(&text);
        assert_eq!(dnssd_percent_decode("%+A%+D%+0%-1%ZZ"), "%+A%+D%+0%-1%ZZ");
        if !text.contains('%') && std::str::from_utf8(data).is_ok() {
            assert_eq!(decoded, text);
        }

        let mut parts = text.splitn(3, '\0');
        let p0 = parts.next().unwrap_or("");
        let p1 = parts.next().unwrap_or(p0);
        let p2 = parts.next().unwrap_or(p1);

        if let Some(parsed) = parse_dnssd_uri(&text) {
            if name == "seed-wide-area-ipps" {
                saw_wide_area = true;
                assert_eq!(parsed.domain, "corp.example.com.");
                assert_eq!(parsed.service_type(), "_ipps._tcp.corp.example.com.");
            }
            verify_dnssd_parsed(&parsed, p1, p2);
        }
        if let Some(parsed) = parse_dnssd_uri(p0) {
            verify_dnssd_parsed(&parsed, p1, p2);
        }

        let synth_ipp = format!("dnssd://{p0}._ipp._tcp.local./{p1}?uuid={p2}");
        if let Some(parsed) = parse_dnssd_uri(&synth_ipp) {
            verify_dnssd_parsed(&parsed, p1, p2);
        }
        let synth_wide_area = format!("dnssd://{p0}._ipps._tcp.corp.example./{p1}?uuid={p2}");
        if let Some(parsed) = parse_dnssd_uri(&synth_wide_area) {
            verify_dnssd_parsed(&parsed, p1, p2);
        }

        // format_ipp_uri invariants
        assert!(format_ipp_uri(false, p0, 0, p1).is_none());
        assert!(format_ipp_uri(true, "", 631, p1).is_none());
        assert!(format_ipp_uri(true, "printer.local.", 631, "ipp/print?evil=1").is_none());
        assert!(format_ipp_uri(false, "printer.local.", 631, "ipp/print\r\n").is_none());
        let port = u16::from_be_bytes([
            data.first().copied().unwrap_or(0),
            data.get(1).copied().unwrap_or(0),
        ]);
        for (secure, p) in [(false, port), (true, 631)] {
            if let Some(uri) = format_ipp_uri(secure, p0, p, p1) {
                let prefix = if secure { "ipps://" } else { "ipp://" };
                assert!(uri.starts_with(prefix));
                assert!(!uri
                    .bytes()
                    .any(|b| b <= 0x20 || b == 0x7f || b == b'?' || b == b'#'));
            }
        }

        let subtypes = parse_subtypes(Some(p0));
        let _ = service_regtype("_ipp._tcp.local.", &subtypes);
        let _ = service_regtypes("_ipp._tcp.local.", &subtypes);
        let _ = effective_pdl(p0);
        let _ = pdl_from_mime_types(&[p0, p1]);
        let ptype = u32::from_be_bytes([
            data.first().copied().unwrap_or(0),
            data.get(1).copied().unwrap_or(0),
            data.get(2).copied().unwrap_or(0),
            data.get(3).copied().unwrap_or(0),
        ]);
        let _ = default_urf(ptype);
        let sp = SharedPrinter {
            name: p0.to_string(),
            info: p1.to_string(),
            make_model: p1.to_string(),
            location: p2.to_string(),
            pdl: p0.to_string(),
            printer_type: ptype,
            printer_state: 3,
            uuid: p2.to_string(),
            is_class: data.len().is_multiple_of(2),
            is_fax: data.len().is_multiple_of(3),
        };
        let _ = build_txt_record_for(&sp, p1, data.len() % 2 == 1, Some(p2), true);
    }

    assert!(
        saw_wide_area,
        "seed-wide-area-ipps missing or failed to parse"
    );
}
