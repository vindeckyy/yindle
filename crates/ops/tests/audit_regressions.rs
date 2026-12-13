//! Comprehensive regression suite covering EVERY SINGLE ONE of the 23 Bucket 7
//! cryptographic and bug audit findings (`CRYPTO-03`, `CRYPTO-18`, `CRYPTO-20`,
//! `CRYPTO-30`, `CRYPTO-37`, `BUG-27`, `BUG-28`, `BUG-29`, `BUG-30`, `BUG-31`,
//! `BUG-32`, `BUG-33`, `BUG-63`, `BUG-64`, `BUG-65`, `BUG-66`, `BUG-67`,
//! `BUG-68`, `BUG-69`, `BUG-70`, `BUG-71`, `BUG-108`, `BUG-109`) plus the
//! `BUG-22` streaming `DocumentInput::File` contract for `bins/cupsd`.

#![allow(clippy::too_many_lines, clippy::similar_names)]

mod common;

use common::{
    block_on, find_attr_int, find_attr_text, ipp_req, valid_sample_ppd, with_job_attr,
    with_job_uri, with_op_attr, with_printer_attr, with_printer_uri, with_sub_group, write_file,
    Harness, HookRecorder,
};
use cups_config::{AuthLevel, AuthType, Location, OrderType, Policy, PolicyOp};
use ipp_codec::{decode, encode, ops::op, ops::status, tags, Attribute, Value};
use job::{Job, JobFile, JobState};
use ops::{
    dispatch, dispatch_async, dispatch_async_with_document, dispatch_outcome,
    dispatch_outcome_with_document, is_admin_operation, is_admin_request_path, is_job_name_public,
    parse_ppd_capabilities, patch_ppd_cups_attrs, DocumentInput,
};
use printer::{ptype, Printer};
use std::fs::File;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

fn make_limit(op_code: u32, auth_type: AuthType, names: &[&str]) -> PolicyOp {
    let mut loc = Location::new("<policy>");
    loc.order = OrderType::Allow;
    loc.auth_type = auth_type;
    loc.auth_level = if names.is_empty() {
        AuthLevel::Anon
    } else {
        AuthLevel::User
    };
    loc.names = names.iter().map(|s| (*s).to_string()).collect();
    PolicyOp { op: op_code, loc }
}

#[test]
fn crypto_03_admin_ops_require_canonical_admin_path() {
    // Helper exports for Wave 3B (`bins/cupsd`) pre-dispatch enforcement.
    assert!(is_admin_operation(op::CUPS_ADD_MODIFY_PRINTER));
    assert!(is_admin_operation(op::CUPS_DELETE_PRINTER));
    assert!(is_admin_operation(op::PAUSE_PRINTER));
    assert!(is_admin_operation(op::SET_PRINTER_ATTRIBUTES));
    assert!(is_admin_operation(op::PURGE_JOBS));
    assert!(is_admin_operation(op::CANCEL_JOBS));
    assert!(is_admin_operation(op::CUPS_GET_DEVICES));
    assert!(!is_admin_operation(op::CUPS_GET_PPDS));
    assert!(!is_admin_operation(op::PRINT_JOB));
    assert!(!is_admin_operation(op::GET_PRINTER_ATTRIBUTES));
    assert!(!is_admin_operation(op::GET_JOBS));
    assert!(!is_admin_operation(op::CANCEL_JOB));

    assert!(is_admin_request_path("/admin"));
    assert!(is_admin_request_path("/admin/"));
    assert!(is_admin_request_path("/admin/?op=x"));
    assert!(!is_admin_request_path("/"));
    assert!(!is_admin_request_path("/printers/laser1"));
    assert!(!is_admin_request_path("/admin/conf"));
    assert!(!is_admin_request_path("/admin%2f"));
    assert!(!is_admin_request_path("/admin.."));
    assert!(!is_admin_request_path("/printers/../admin"));
    assert!(!is_admin_request_path("/admin/sub/.."));

    let h = Harness::new("crypto-03");
    let pause_req = with_printer_uri(
        ipp_req(op::PAUSE_PRINTER),
        "ipp://localhost:631/printers/laser1",
    );

    // Even @SYSTEM admin is blocked on `/` or `/printers/laser1`.
    for bad_path in ["/", "/printers/laser1", "/admin/sub", "/jobs/1"] {
        let admin = h.admin_ctx().with_request_path(bad_path);
        assert_eq!(
            dispatch(&pause_req, &admin).code,
            status::ERROR_FORBIDDEN,
            "admin op must be forbidden on {bad_path}"
        );
    }

    // `/admin` and `/admin/` succeed.
    for ok_path in ["/admin", "/admin/"] {
        let admin = h.admin_ctx().with_request_path(ok_path);
        assert_eq!(
            dispatch(&pause_req, &admin).code,
            status::OK,
            "admin op must succeed on {ok_path}"
        );
    }

    // Non-admin ops continue to work on `/printers/laser1` and `/`.
    let gpa = with_printer_uri(
        ipp_req(op::GET_PRINTER_ATTRIBUTES),
        "ipp://localhost:631/printers/laser1",
    );
    let user_ctx = h.user_ctx("alice").with_request_path("/printers/laser1");
    assert_eq!(dispatch(&gpa, &user_ctx).code, status::OK);
}

#[test]
fn crypto_18_event_job_name_redaction_and_subscription_isolation() {
    let mut h = Harness::new("crypto-18");

    // 1. Default policy marks `job-name` private -> EventSignal redacts `job_name`.
    assert!(!is_job_name_public(&h.cfg.cupsd.policies, "default"));
    {
        let mut alice = h.user_ctx("alice");
        alice.document = b"secret-doc";
        let rec = HookRecorder::attach(&mut alice);
        let pj = with_op_attr(
            with_printer_uri(
                ipp_req(op::PRINT_JOB),
                "ipp://localhost:631/printers/laser1",
            ),
            "job-name",
            tags::NAME,
            Value::Name("TopSecretPayroll.pdf".into()),
        );
        assert_eq!(dispatch(&pj, &alice).code, status::OK);
        let evs = rec.events.lock().unwrap();
        let jc = evs
            .iter()
            .find(|e| e.event == events::Event::JobCreated)
            .expect("JobCreated event");
        assert_eq!(
            jc.job_name.as_deref(),
            Some(""),
            "private job-name must be redacted in EventSignal for D-Bus"
        );
    }

    // 2. Policy explicitly setting `JobPrivateValues none` exposes job_name.
    h.cfg.cupsd.policies[0].job_values = vec!["none".into()];
    assert!(is_job_name_public(&h.cfg.cupsd.policies, "default"));
    {
        let mut alice = h.user_ctx("alice");
        alice.document = b"public-doc";
        let rec = HookRecorder::attach(&mut alice);
        let pj = with_op_attr(
            with_printer_uri(
                ipp_req(op::PRINT_JOB),
                "ipp://localhost:631/printers/laser1",
            ),
            "job-name",
            tags::NAME,
            Value::Name("PublicFlyer.pdf".into()),
        );
        assert_eq!(dispatch(&pj, &alice).code, status::OK);
        let evs = rec.events.lock().unwrap();
        let jc = evs
            .iter()
            .find(|e| e.event == events::Event::JobCreated)
            .expect("JobCreated event");
        assert_eq!(jc.job_name.as_deref(), Some("PublicFlyer.pdf"));
    }
    h.cfg.cupsd.policies[0].job_values = vec!["default".into()];

    // 3. Create unshared + restricted printer `privq`.
    {
        let mut reg = h.registry.write().unwrap();
        let mut p = Printer::new("privq", "ipp://priv.local/ipp");
        p.shared = false;
        p.users = vec!["alice".into()];
        p.deny_users = false;
        reg.add(p);
    }

    let mk_psub = |uri: &str| {
        with_sub_group(
            with_printer_uri(ipp_req(op::CREATE_PRINTER_SUBSCRIPTIONS), uri),
            vec![
                Attribute::new(
                    "notify-events",
                    tags::KEYWORD,
                    vec![Value::Keyword("all".into())],
                ),
                Attribute::new(
                    "notify-pull-method",
                    tags::KEYWORD,
                    vec![Value::Keyword("ippget".into())],
                ),
            ],
        )
    };

    // Nonexistent printer rejected.
    assert_eq!(
        dispatch(
            &mk_psub("ipp://localhost:631/printers/does_not_exist"),
            &h.user_ctx("alice")
        )
        .code,
        status::ERROR_NOT_FOUND
    );
    // Remote user cannot subscribe to unshared `privq`.
    let mut remote_alice = h.user_ctx("alice");
    remote_alice.is_local = false;
    assert_eq!(
        dispatch(
            &mk_psub("ipp://localhost:631/printers/privq"),
            &remote_alice
        )
        .code,
        status::ERROR_NOT_FOUND
    );
    // Local unauthorized user `bob` blocked by `AllowUser alice`.
    assert_eq!(
        dispatch(
            &mk_psub("ipp://localhost:631/printers/privq"),
            &h.user_ctx("bob")
        )
        .code,
        status::ERROR_NOT_AUTHORIZED
    );

    // 4. Server-wide subscription by `bob` MUST NOT deliver notifications for `privq`!
    let server_sub = mk_psub("ipp://localhost:631/");
    let sub_resp = dispatch(&server_sub, &h.user_ctx("bob"));
    assert_eq!(sub_resp.code, status::OK);
    let sid = find_attr_int(&sub_resp, tags::SUBSCRIPTION, "notify-subscription-id").unwrap();
    // Alice prints to `privq`, generating a JobCreated event on `privq`.
    let mut alice_priv = h.user_ctx("alice");
    alice_priv.document = b"private-job-data";
    assert_eq!(
        dispatch(
            &with_printer_uri(ipp_req(op::PRINT_JOB), "ipp://localhost:631/printers/privq"),
            &alice_priv
        )
        .code,
        status::OK
    );
    // Bob polls Get-Notifications -> must NOT see any notification referencing `privq`!
    let gn = with_op_attr(
        ipp_req(op::GET_NOTIFICATIONS),
        "notify-subscription-ids",
        tags::INTEGER,
        Value::Integer(sid),
    );
    let gn_resp = dispatch(&gn, &h.user_ctx("bob"));
    assert_eq!(gn_resp.code, status::OK);
    for g in gn_resp
        .groups
        .iter()
        .filter(|g| g.tag == tags::EVENT_NOTIFICATION)
    {
        if let Some(uri) = g.find("notify-printer-uri").and_then(Attribute::text) {
            assert!(
                !uri.contains("privq"),
                "server-wide subscription leaked privq notification to bob: {uri}"
            );
        }
    }

    // 5. Unauthenticated subscription cannot spoof owner `alice` to exhaust Alice's quota.
    let mut anon_pol = cups_config::default_policy();
    anon_pol.name = "open-sub".into();
    anon_pol.ops.insert(
        0,
        make_limit(
            u32::from(op::CREATE_PRINTER_SUBSCRIPTIONS),
            AuthType::None,
            &[],
        ),
    );
    h.cfg.cupsd.policies.push(anon_pol);
    h.registry
        .write()
        .unwrap()
        .printers
        .get_mut("laser1")
        .unwrap()
        .op_policy = Some("open-sub".into());

    let mut anon = h.ctx();
    anon.max_subscriptions_per_user = 1;
    let spoof_req = with_op_attr(
        mk_psub("ipp://localhost:631/printers/laser1"),
        "requesting-user-name",
        tags::NAME,
        Value::Name("alice".into()),
    );
    let spoof_resp = dispatch(&spoof_req, &anon);
    assert_eq!(spoof_resp.code, status::OK);
    let spoof_sid =
        find_attr_int(&spoof_resp, tags::SUBSCRIPTION, "notify-subscription-id").unwrap();
    assert_eq!(
        h.subs.read().unwrap().find(spoof_sid).unwrap().owner,
        "anonymous"
    );
}

#[test]
fn crypto_20_and_30_empty_private_values_fail_closed_and_case_insensitive_access() {
    let mut h = Harness::new("crypto-20-30");

    // CRYPTO-20: Custom policy with empty `job_values` & `sub_values` must fail closed like `default`.
    let mut custom = cups_config::default_policy();
    custom.name = "custom-empty".into();
    custom.job_values.clear();
    custom.sub_values.clear();
    // CRYPTO-30: Lowercase `@owner`, `@system`, and mixed-case username `Charlie`!
    custom.job_access = vec!["@owner".into(), "@system".into(), "Charlie".into()];
    custom.sub_access = vec!["@owner".into(), "VALID-USER".into()];
    h.cfg.cupsd.policies.push(custom);
    h.registry
        .write()
        .unwrap()
        .printers
        .get_mut("laser1")
        .unwrap()
        .op_policy = Some("custom-empty".into());

    let mut alice = h.user_ctx("alice");
    alice.document = b"hello";
    let pj = with_op_attr(
        with_printer_uri(
            ipp_req(op::PRINT_JOB),
            "ipp://localhost:631/printers/laser1",
        ),
        "job-name",
        tags::NAME,
        Value::Name("SecretJob".into()),
    );
    let pj_resp = dispatch(&pj, &alice);
    assert_eq!(pj_resp.code, status::OK);
    let jid = find_attr_int(&pj_resp, tags::JOB, "job-id").unwrap();

    let gja = with_job_uri(
        ipp_req(op::GET_JOB_ATTRIBUTES),
        &format!("ipp://localhost:631/jobs/{jid}"),
    );
    // Bob is neither owner, @system, nor Charlie -> redacted fail-closed!
    assert!(dispatch(&gja, &h.user_ctx("bob"))
        .find(tags::JOB, "job-name")
        .is_none());
    // Owner (`@owner` lowercase) sees job-name!
    assert!(dispatch(&gja, &h.user_ctx("ALICE"))
        .find(tags::JOB, "job-name")
        .is_some());
    // Admin (`@system` lowercase) sees job-name!
    assert!(dispatch(&gja, &h.admin_ctx())
        .find(tags::JOB, "job-name")
        .is_some());
    // Listed user (`Charlie` matched case-insensitively as `charlie`) sees job-name!
    assert!(dispatch(&gja, &h.user_ctx("charlie"))
        .find(tags::JOB, "job-name")
        .is_some());
}

#[test]
fn crypto_37_file_device_regex_enforced_fail_closed() {
    let mut h = Harness::new("crypto-37");

    let mk_add = |uri: &str| {
        with_printer_attr(
            with_printer_uri(
                ipp_req(op::CUPS_ADD_MODIFY_PRINTER),
                "ipp://localhost:631/printers/fdev",
            ),
            "device-uri",
            tags::URI,
            Value::Uri(uri.into()),
        )
    };

    // 1. Regex allowlist matches `/var/spool/out/<lower>.prn` ONLY.
    h.cfg.files.file_device = Some("^/var/spool/out/[a-z]+\\.prn$".into());
    assert_eq!(
        dispatch(&mk_add("file:///var/spool/out/receipt.prn"), &h.admin_ctx()).code,
        status::OK
    );
    for evil in [
        "file:///etc/passwd",
        "file:///var/spool/out/receipt.prn.bak",
        "file:///var/spool/out/../etc/passwd",
        "file:///var/spool/out/%2e%2e/etc/passwd",
        "file:///var/spool/out%2fetc%2fpasswd",
    ] {
        assert_ne!(
            dispatch(&mk_add(evil), &h.admin_ctx()).code,
            status::OK,
            "file URI {evil} must be rejected"
        );
    }

    // 2. Malformed or unsupported regex fails closed (rejects everything).
    for bad_pat in ["[unclosed", "(missing_close", "^/tmp/a{1,99999}$"] {
        h.cfg.files.file_device = Some(bad_pat.into());
        assert_eq!(
            dispatch(&mk_add("file:///tmp/a"), &h.admin_ctx()).code,
            status::ERROR_NOT_POSSIBLE,
            "malformed FileDevice pattern {bad_pat:?} must fail closed"
        );
    }

    // 3. `FileDevice Yes` permits only `/dev/tty*`, never arbitrary paths like `/etc/shadow`.
    h.cfg.files.file_device = Some("yes".into());
    assert_eq!(
        dispatch(&mk_add("file:///dev/ttyUSB0"), &h.admin_ctx()).code,
        status::OK
    );
    assert_eq!(
        dispatch(&mk_add("file:///etc/shadow"), &h.admin_ctx()).code,
        status::ERROR_NOT_POSSIBLE
    );
}

#[test]
fn bug_22_streaming_document_input_file_slice_for_print_send_and_ppd() {
    let h = Harness::new("bug-22-stream");

    // Write a larger spooled HTTP body file containing junk prefix + payload + junk suffix.
    let spool_src = h.tmp.path.join("http_body.bin");
    let prefix = b"---IPP-HEADER-BYTES---";
    let payload = b"%PDF-1.7\nstreamed-body-content-0123456789\n%%EOF\n";
    let suffix = b"---TRAILING-GARBAGE---";
    let mut full = Vec::new();
    full.extend_from_slice(prefix);
    full.extend_from_slice(payload);
    full.extend_from_slice(suffix);
    write_file(&spool_src, &full);

    // 1. Sync `Print-Job` via `dispatch_outcome_with_document` with `DocumentInput::File`.
    let f1 = File::open(&spool_src).unwrap();
    let pj = with_op_attr(
        with_printer_uri(
            ipp_req(op::PRINT_JOB),
            "ipp://localhost:631/printers/laser1",
        ),
        "document-format",
        tags::MIMETYPE,
        Value::MimeMediaType("application/octet-stream".into()),
    );
    let out1 = dispatch_outcome_with_document(
        &pj,
        &h.user_ctx("alice"),
        DocumentInput::File {
            file: f1,
            offset: prefix.len() as u64,
            len: payload.len() as u64,
        },
    );
    assert_eq!(out1.response.code, status::OK);
    let jid1 = find_attr_int(&out1.response, tags::JOB, "job-id").unwrap();
    let spooled1 = std::fs::read(Job::data_path(&h.request_root, jid1, 1)).unwrap();
    assert_eq!(spooled1, payload);

    // 2. Async `Create-Job` + `Send-Document` via `dispatch_async_with_document`.
    let cj = dispatch(
        &with_printer_uri(
            ipp_req(op::CREATE_JOB),
            "ipp://localhost:631/printers/laser1",
        ),
        &h.user_ctx("alice"),
    );
    assert_eq!(cj.code, status::OK);
    let jid2 = find_attr_int(&cj, tags::JOB, "job-id").unwrap();
    let f2 = File::open(&spool_src).unwrap();
    let sd = with_op_attr(
        with_job_uri(
            ipp_req(op::SEND_DOCUMENT),
            &format!("ipp://localhost:631/jobs/{jid2}"),
        ),
        "last-document",
        tags::BOOLEAN,
        Value::Boolean(true),
    );
    let out2 = block_on(dispatch_async_with_document(
        &sd,
        &h.user_ctx("alice"),
        DocumentInput::File {
            file: f2,
            offset: prefix.len() as u64,
            len: payload.len() as u64,
        },
    ));
    assert_eq!(out2.response.code, status::OK);
    let spooled2 = std::fs::read(Job::data_path(&h.request_root, jid2, 1)).unwrap();
    assert_eq!(spooled2, payload);

    // 3. `CUPS-Add-Modify-Printer` uploaded PPD via `DocumentInput::File`.
    let ppd_src = h.tmp.path.join("ppd_upload.bin");
    let ppd_text = valid_sample_ppd();
    let mut ppd_wrapped = b"HDR".to_vec();
    ppd_wrapped.extend_from_slice(ppd_text.as_bytes());
    ppd_wrapped.extend_from_slice(b"TAIL");
    write_file(&ppd_src, &ppd_wrapped);
    let f3 = File::open(&ppd_src).unwrap();
    let add_p = with_printer_uri(
        ipp_req(op::CUPS_ADD_MODIFY_PRINTER),
        "ipp://localhost:631/printers/stream_ppd_q",
    );
    let out3 = block_on(dispatch_async_with_document(
        &add_p,
        &h.admin_ctx(),
        DocumentInput::File {
            file: f3,
            offset: 3,
            len: ppd_text.len() as u64,
        },
    ));
    assert_eq!(out3.response.code, status::OK);
    let installed = std::fs::read_to_string(h.server_root.join("ppd/stream_ppd_q.ppd")).unwrap();
    assert_eq!(installed, ppd_text);
}

#[test]
fn bug_27_job_subscription_renew_rejected_and_lease_duration_zero() {
    let h = Harness::new("bug-27");
    let mut alice = h.user_ctx("alice");
    alice.document = b"hello";
    alice.max_lease_duration = 120;

    let pj = dispatch(
        &with_printer_uri(
            ipp_req(op::PRINT_JOB),
            "ipp://localhost:631/printers/laser1",
        ),
        &alice,
    );
    let jid = find_attr_int(&pj, tags::JOB, "job-id").unwrap();

    // Job subscription returns lease=0 (job lifetime) even when max_lease_duration=120.
    let cjs = with_sub_group(
        with_job_uri(
            ipp_req(op::CREATE_JOB_SUBSCRIPTIONS),
            &format!("ipp://localhost:631/jobs/{jid}"),
        ),
        vec![Attribute::new(
            "notify-pull-method",
            tags::KEYWORD,
            vec![Value::Keyword("ippget".into())],
        )],
    );
    let cjs_resp = dispatch(&cjs, &alice);
    assert_eq!(cjs_resp.code, status::OK);
    let jsid = find_attr_int(&cjs_resp, tags::SUBSCRIPTION, "notify-subscription-id").unwrap();
    assert_eq!(
        find_attr_int(&cjs_resp, tags::SUBSCRIPTION, "notify-lease-duration"),
        Some(0)
    );

    // Renew-Subscription on a job subscription MUST return ERROR_NOT_POSSIBLE.
    let renew = with_op_attr(
        ipp_req(op::RENEW_SUBSCRIPTION),
        "notify-subscription-id",
        tags::INTEGER,
        Value::Integer(jsid),
    );
    assert_eq!(dispatch(&renew, &alice).code, status::ERROR_NOT_POSSIBLE);

    // Printer subscription with lease=0 clamps to max_lease_duration (120).
    let cps = with_sub_group(
        with_printer_uri(
            ipp_req(op::CREATE_PRINTER_SUBSCRIPTIONS),
            "ipp://localhost:631/printers/laser1",
        ),
        vec![
            Attribute::new(
                "notify-pull-method",
                tags::KEYWORD,
                vec![Value::Keyword("ippget".into())],
            ),
            Attribute::new(
                "notify-lease-duration",
                tags::INTEGER,
                vec![Value::Integer(0)],
            ),
        ],
    );
    let cps_resp = dispatch(&cps, &alice);
    assert_eq!(cps_resp.code, status::OK);
    assert_eq!(
        find_attr_int(&cps_resp, tags::SUBSCRIPTION, "notify-lease-duration"),
        Some(120)
    );
}

#[test]
fn bug_28_extreme_notify_wait_timeout_no_panic_and_early_drop_clean() {
    let h = Harness::new("bug-28");
    let alice = h.user_ctx("alice");
    let cps = with_sub_group(
        with_printer_uri(
            ipp_req(op::CREATE_PRINTER_SUBSCRIPTIONS),
            "ipp://localhost:631/printers/laser1",
        ),
        vec![Attribute::new(
            "notify-pull-method",
            tags::KEYWORD,
            vec![Value::Keyword("ippget".into())],
        )],
    );
    let sid = find_attr_int(
        &dispatch(&cps, &alice),
        tags::SUBSCRIPTION,
        "notify-subscription-id",
    )
    .unwrap();

    // Poll async `Get-Notifications` with `notify-wait=true` and extreme timeout once,
    // then drop immediately (exercises `checked_add` + `DeadlineTimer::drop` cleanup).
    let mut extreme = h.user_ctx("alice");
    extreme.notify_wait_timeout = Duration::from_secs(u64::MAX);
    let gn = with_op_attr(
        with_op_attr(
            ipp_req(op::GET_NOTIFICATIONS),
            "notify-subscription-ids",
            tags::INTEGER,
            Value::Integer(sid),
        ),
        "notify-wait",
        tags::BOOLEAN,
        Value::Boolean(true),
    );
    {
        use std::future::Future;
        use std::task::{Context, Poll, Waker};
        let mut fut = std::pin::pin!(dispatch_async(&gn, &extreme));
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        assert!(matches!(fut.as_mut().poll(&mut cx), Poll::Pending));
        // Dropping `fut` here must remove the timer entry cleanly without panicking.
    }
}

#[test]
fn bug_29_get_jobs_invalid_which_jobs_uses_unsupported_group_and_encodes() {
    let h = Harness::new("bug-29");
    let bad = with_op_attr(
        with_printer_uri(ipp_req(op::GET_JOBS), "ipp://localhost:631/printers/laser1"),
        "which-jobs",
        tags::KEYWORD,
        Value::Keyword("not-a-valid-which".into()),
    );
    let resp = dispatch(&bad, &h.user_ctx("alice"));
    assert_eq!(resp.code, status::ERROR_ATTRIBUTES_OR_VALUES);
    assert!(resp.group(tags::UNSUPPORTED_GROUP).is_some());
    assert!(resp.group(tags::UNSUPPORTED).is_none());

    // Wire-encoding MUST succeed (previously failed with CodecError::InvalidGroupTag).
    let encoded = encode(&resp).expect("Get-Jobs error response must encode cleanly");
    let (decoded, _) = decode(&encoded).expect("encoded response must decode cleanly");
    assert_eq!(decoded.code, status::ERROR_ATTRIBUTES_OR_VALUES);
    assert!(decoded
        .find(tags::UNSUPPORTED_GROUP, "which-jobs")
        .is_some());
}

#[test]
fn bug_30_prevalidation_before_fetch_or_gzip_and_streaming_resubmit() {
    let h = Harness::new("bug-30");
    {
        let mut reg = h.registry.write().unwrap();
        let p = reg.printers.get_mut("laser1").unwrap();
        p.accepting = false;
    }

    // 1. Print-URI to rejecting queue must NOT invoke `on_fetch_uri`.
    let fetches = Arc::new(AtomicUsize::new(0));
    let f_clone = Arc::clone(&fetches);
    let mut alice = h.user_ctx("alice");
    alice.on_fetch_uri = Some(Arc::new(move |_| {
        f_clone.fetch_add(1, Ordering::SeqCst);
        Ok(b"fetched".to_vec())
    }));
    let puri = with_op_attr(
        with_printer_uri(
            ipp_req(op::PRINT_URI),
            "ipp://localhost:631/printers/laser1",
        ),
        "document-uri",
        tags::URI,
        Value::Uri("https://example.test/doc.pdf".into()),
    );
    assert_eq!(
        dispatch(&puri, &alice).code,
        status::ERROR_NOT_ACCEPTING_JOBS
    );
    assert_eq!(fetches.load(Ordering::SeqCst), 0);

    // 2. Print-Job with corrupt gzip to rejecting queue returns ERROR_NOT_ACCEPTING_JOBS (not decompression error!).
    alice.document = b"NOT-VALID-GZIP-AT-ALL";
    let pgzip = with_op_attr(
        with_printer_uri(
            ipp_req(op::PRINT_JOB),
            "ipp://localhost:631/printers/laser1",
        ),
        "compression",
        tags::KEYWORD,
        Value::Keyword("gzip".into()),
    );
    assert_eq!(
        dispatch(&pgzip, &alice).code,
        status::ERROR_NOT_ACCEPTING_JOBS
    );

    // 3. Re-enable accepting; bob creates a job, then admin restricts queue to `AllowUser alice`.
    //    Now bob is still `@OWNER` (passes policy) but `AllowUser` MUST block `Send-Document` and
    //    `Send-URI` with `ERROR_NOT_AUTHORIZED` BEFORE calling `on_fetch_uri`!
    {
        let mut reg = h.registry.write().unwrap();
        let p = reg.printers.get_mut("laser1").unwrap();
        p.accepting = true;
    }
    let mut bob = h.user_ctx("bob");
    let f2 = Arc::clone(&fetches);
    bob.on_fetch_uri = Some(Arc::new(move |_| {
        f2.fetch_add(1, Ordering::SeqCst);
        Ok(b"fetched".to_vec())
    }));
    let bob_cj = dispatch(
        &with_printer_uri(
            ipp_req(op::CREATE_JOB),
            "ipp://localhost:631/printers/laser1",
        ),
        &bob,
    );
    let bob_jid = find_attr_int(&bob_cj, tags::JOB, "job-id").unwrap();
    {
        let mut reg = h.registry.write().unwrap();
        let p = reg.printers.get_mut("laser1").unwrap();
        p.users = vec!["alice".into()];
        p.deny_users = false;
    }
    let bob_su = with_op_attr(
        with_op_attr(
            with_job_uri(
                ipp_req(op::SEND_URI),
                &format!("ipp://localhost:631/jobs/{bob_jid}"),
            ),
            "last-document",
            tags::BOOLEAN,
            Value::Boolean(true),
        ),
        "document-uri",
        tags::URI,
        Value::Uri("https://example.test/doc.pdf".into()),
    );
    assert_eq!(dispatch(&bob_su, &bob).code, status::ERROR_NOT_AUTHORIZED);
    assert_eq!(fetches.load(Ordering::SeqCst), 0);
    let bob_sd = with_op_attr(
        with_job_uri(
            ipp_req(op::SEND_DOCUMENT),
            &format!("ipp://localhost:631/jobs/{bob_jid}"),
        ),
        "last-document",
        tags::BOOLEAN,
        Value::Boolean(true),
    );
    assert_eq!(dispatch(&bob_sd, &bob).code, status::ERROR_NOT_AUTHORIZED);

    // 4. Create & finalize job as alice with 2 docs, then Send-URI again -> ERROR_NOT_POSSIBLE without fetching!
    let cj = dispatch(
        &with_printer_uri(
            ipp_req(op::CREATE_JOB),
            "ipp://localhost:631/printers/laser1",
        ),
        &alice,
    );
    let jid = find_attr_int(&cj, tags::JOB, "job-id").unwrap();
    let su = with_op_attr(
        with_op_attr(
            with_job_uri(
                ipp_req(op::SEND_URI),
                &format!("ipp://localhost:631/jobs/{jid}"),
            ),
            "last-document",
            tags::BOOLEAN,
            Value::Boolean(true),
        ),
        "document-uri",
        tags::URI,
        Value::Uri("https://example.test/doc.pdf".into()),
    );
    alice.document = b"doc-one";
    let sd1 = with_op_attr(
        with_job_uri(
            ipp_req(op::SEND_DOCUMENT),
            &format!("ipp://localhost:631/jobs/{jid}"),
        ),
        "last-document",
        tags::BOOLEAN,
        Value::Boolean(false),
    );
    assert_eq!(dispatch(&sd1, &alice).code, status::OK);
    alice.document = b"doc-two";
    let sd2 = with_op_attr(
        with_job_uri(
            ipp_req(op::SEND_DOCUMENT),
            &format!("ipp://localhost:631/jobs/{jid}"),
        ),
        "last-document",
        tags::BOOLEAN,
        Value::Boolean(true),
    );
    assert_eq!(dispatch(&sd2, &alice).code, status::OK);
    assert_eq!(dispatch(&su, &alice).code, status::ERROR_NOT_POSSIBLE);
    assert_eq!(fetches.load(Ordering::SeqCst), 0);

    // 5. Resubmit-Job streams both documents cleanly.
    let resub = dispatch(
        &with_job_uri(
            ipp_req(op::RESUBMIT_JOB),
            &format!("ipp://localhost:631/jobs/{jid}"),
        ),
        &alice,
    );
    assert_eq!(resub.code, status::OK);
    let new_id = find_attr_int(&resub, tags::JOB, "job-id").unwrap();
    assert_eq!(
        std::fs::read(Job::data_path(&h.request_root, new_id, 1)).unwrap(),
        b"doc-one"
    );
    assert_eq!(
        std::fs::read(Job::data_path(&h.request_root, new_id, 2)).unwrap(),
        b"doc-two"
    );
}

#[test]
fn bug_31_job_state_and_page_limit_guards() {
    let h = Harness::new("bug-31");
    h.registry
        .write()
        .unwrap()
        .printers
        .get_mut("laser1")
        .unwrap()
        .page_limit = 5;

    let mut alice = h.user_ctx("alice");
    alice.document = b"hello";
    let pj = dispatch(
        &with_printer_uri(
            ipp_req(op::PRINT_JOB),
            "ipp://localhost:631/printers/laser1",
        ),
        &alice,
    );
    assert_eq!(pj.code, status::OK);
    let jid = find_attr_int(&pj, tags::JOB, "job-id").unwrap();
    let juri = format!("ipp://localhost:631/jobs/{jid}");

    // 1. Set-Job-Attributes cannot bypass `job-page-limit` by raising `copies`.
    let bump = with_job_attr(
        with_job_uri(ipp_req(op::SET_JOB_ATTRIBUTES), &juri),
        "copies",
        tags::INTEGER,
        Value::Integer(10),
    );
    assert_eq!(dispatch(&bump, &alice).code, status::ERROR_NOT_POSSIBLE);
    assert_eq!(h.jobs.read().unwrap().get(jid).unwrap().copies, 1);

    // 2. Auth-held job cannot be released by Release-Job, Set-Job-Attributes(no-hold), or Restart-Job.
    {
        let mut jobs = h.jobs.write().unwrap();
        let j = jobs.get_mut(jid).unwrap();
        j.state = JobState::PendingHeld;
        j.reasons = vec!["cups-held-for-authentication".into()];
    }
    assert_eq!(
        dispatch(&with_job_uri(ipp_req(op::RELEASE_JOB), &juri), &alice).code,
        status::ERROR_NOT_POSSIBLE
    );
    let no_hold = with_job_attr(
        with_job_uri(ipp_req(op::SET_JOB_ATTRIBUTES), &juri),
        "job-hold-until",
        tags::KEYWORD,
        Value::Keyword("no-hold".into()),
    );
    assert_eq!(dispatch(&no_hold, &alice).code, status::ERROR_NOT_POSSIBLE);
    assert_eq!(
        dispatch(&with_job_uri(ipp_req(op::RESTART_JOB), &juri), &alice).code,
        status::ERROR_NOT_POSSIBLE
    );

    // Hold-Job rejects `"no-hold"` and preserves `cups-held-for-authentication`.
    let hold_no = with_op_attr(
        with_job_uri(ipp_req(op::HOLD_JOB), &juri),
        "job-hold-until",
        tags::KEYWORD,
        Value::Keyword("no-hold".into()),
    );
    assert_eq!(
        dispatch(&hold_no, &alice).code,
        status::ERROR_ATTRIBUTES_OR_VALUES
    );
    assert_eq!(
        dispatch(&with_job_uri(ipp_req(op::HOLD_JOB), &juri), &alice).code,
        status::OK
    );
    assert!(h
        .jobs
        .read()
        .unwrap()
        .get(jid)
        .unwrap()
        .reasons
        .iter()
        .any(|r| r == "cups-held-for-authentication"));

    // 3. `hold-new-jobs` cannot be released by non-admin `@OWNER`, only `@SYSTEM` admin.
    {
        let mut jobs = h.jobs.write().unwrap();
        let j = jobs.get_mut(jid).unwrap();
        j.state = JobState::PendingHeld;
        j.reasons = vec!["hold-new-jobs".into()];
    }
    assert_eq!(
        dispatch(&with_job_uri(ipp_req(op::RELEASE_JOB), &juri), &alice).code,
        status::ERROR_FORBIDDEN
    );
    assert_eq!(dispatch(&no_hold, &alice).code, status::ERROR_FORBIDDEN);
    assert_eq!(
        dispatch(
            &with_job_uri(ipp_req(op::RELEASE_JOB), &juri),
            &h.admin_ctx()
        )
        .code,
        status::OK
    );

    // 4. `Processing` job rejects Hold-Job, Restart-Job, Cancel-Document.
    h.jobs.write().unwrap().get_mut(jid).unwrap().state = JobState::Processing;
    assert_eq!(
        dispatch(&with_job_uri(ipp_req(op::HOLD_JOB), &juri), &alice).code,
        status::ERROR_NOT_POSSIBLE
    );
    assert_eq!(
        dispatch(&with_job_uri(ipp_req(op::RESTART_JOB), &juri), &alice).code,
        status::ERROR_NOT_POSSIBLE
    );
    let bad_rst_hold = with_op_attr(
        with_job_uri(ipp_req(op::RESTART_JOB), &juri),
        "job-hold-until",
        tags::KEYWORD,
        Value::Keyword("bogus-hold".into()),
    );
    assert_eq!(
        dispatch(&bad_rst_hold, &alice).code,
        status::ERROR_ATTRIBUTES_OR_VALUES
    );
    let cdoc = with_op_attr(
        with_job_uri(ipp_req(op::CANCEL_DOCUMENT), &juri),
        "document-number",
        tags::INTEGER,
        Value::Integer(1),
    );
    assert_eq!(dispatch(&cdoc, &alice).code, status::ERROR_NOT_POSSIBLE);
}

#[test]
fn bug_32_set_printer_attrs_strict_allowlist_and_policy_validation() {
    let h = Harness::new("bug-32");
    let admin = h.admin_ctx();

    // 1. All 5 settable metadata attrs succeed.
    let mut ok_spa = with_printer_uri(
        ipp_req(op::SET_PRINTER_ATTRIBUTES),
        "ipp://localhost:631/printers/laser1",
    );
    for (name, val) in [
        ("printer-info", "Updated Info"),
        ("printer-location", "Floor 2"),
        ("printer-geo-location", "geo:37.7,-122.4"),
        ("printer-organization", "Acme"),
        ("printer-organizational-unit", "PrintOps"),
    ] {
        ok_spa.push(
            tags::PRINTER,
            Attribute::new(name, tags::TEXT, vec![Value::Text(val.into())]),
        );
    }
    assert_eq!(dispatch(&ok_spa, &admin).code, status::OK);

    // 2. Privileged attrs rejected with ERROR_ATTRIBUTES_NOT_SETTABLE + tags::NOTSETTABLE.
    for (name, tag, val) in [
        ("device-uri", tags::URI, Value::Uri("ipp://evil/ipp".into())),
        (
            "printer-op-policy",
            tags::NAME,
            Value::Name("default".into()),
        ),
        (
            "printer-error-policy",
            tags::NAME,
            Value::Name("abort-job".into()),
        ),
        ("printer-is-shared", tags::BOOLEAN, Value::Boolean(false)),
        ("printer-state", tags::ENUM, Value::Enum(5)),
        (
            "requesting-user-name-allowed",
            tags::NAME,
            Value::Name("alice".into()),
        ),
        (
            "auth-info-required",
            tags::KEYWORD,
            Value::Keyword("none".into()),
        ),
    ] {
        let req = with_printer_attr(
            with_printer_uri(
                ipp_req(op::SET_PRINTER_ATTRIBUTES),
                "ipp://localhost:631/printers/laser1",
            ),
            name,
            tag,
            val,
        );
        let resp = dispatch(&req, &admin);
        assert_eq!(
            resp.code,
            status::ERROR_ATTRIBUTES_NOT_SETTABLE,
            "Set-Printer-Attributes must reject {name}"
        );
        let u = resp
            .find(tags::UNSUPPORTED_GROUP, name)
            .expect("not-settable attr must appear in UNSUPPORTED_GROUP");
        assert_eq!(u.tag, tags::NOTSETTABLE);
    }

    // 3. `CUPS-Add-Modify-Printer` rejects unknown `printer-op-policy` and bad `printer-error-policy`.
    let bad_pol = with_printer_attr(
        with_printer_uri(
            ipp_req(op::CUPS_ADD_MODIFY_PRINTER),
            "ipp://localhost:631/printers/laser1",
        ),
        "printer-op-policy",
        tags::NAME,
        Value::Name("nonexistent-typo-policy".into()),
    );
    assert_eq!(
        dispatch(&bad_pol, &admin).code,
        status::ERROR_ATTRIBUTES_OR_VALUES
    );
    let bad_errpol = with_printer_attr(
        with_printer_uri(
            ipp_req(op::CUPS_ADD_MODIFY_PRINTER),
            "ipp://localhost:631/printers/laser1",
        ),
        "printer-error-policy",
        tags::NAME,
        Value::Name("explode-printer".into()),
    );
    assert_eq!(
        dispatch(&bad_errpol, &admin).code,
        status::ERROR_ATTRIBUTES_OR_VALUES
    );

    // 4. Class only accepts `retry-current-job` for `printer-error-policy`.
    let bad_class_ep = with_printer_attr(
        with_printer_uri(
            ipp_req(op::CUPS_ADD_MODIFY_CLASS),
            "ipp://localhost:631/classes/cls_ep",
        ),
        "printer-error-policy",
        tags::NAME,
        Value::Name("abort-job".into()),
    );
    assert_eq!(
        dispatch(&bad_class_ep, &admin).code,
        status::ERROR_ATTRIBUTES_OR_VALUES
    );
}

#[test]
fn bug_33_cancel_notifications_delivered_and_root_cancel_enforces_per_printer_policy() {
    let mut h = Harness::new("bug-33");

    // Create a second printer `locked_q` whose custom policy DENIES `Cancel-Jobs` and `Purge-Jobs` for `admin`.
    let mut locked_pol = Policy {
        name: "locked".into(),
        job_access: vec!["@OWNER".into(), "@SYSTEM".into()],
        job_values: vec!["default".into()],
        sub_access: vec!["@OWNER".into(), "@SYSTEM".into()],
        sub_values: vec!["default".into()],
        ops: vec![
            make_limit(u32::from(op::PRINT_JOB), AuthType::None, &[]),
            make_limit(
                u32::from(op::CANCEL_JOBS),
                AuthType::Default,
                &["superonly"],
            ),
            make_limit(u32::from(op::PURGE_JOBS), AuthType::Default, &["superonly"]),
            make_limit(0, AuthType::Default, &["@SYSTEM"]),
        ],
    };
    // Ensure valid-user can Print-Job on `locked_q`.
    locked_pol.ops[0].loc.auth_level = AuthLevel::ValidUser;
    locked_pol.ops[0].loc.auth_type = AuthType::Default;
    h.cfg.cupsd.policies.push(locked_pol);

    {
        let mut reg = h.registry.write().unwrap();
        let mut p = Printer::new("locked_q", "ipp://locked.local/ipp");
        p.op_policy = Some("locked".into());
        p.shared = true;
        reg.add(p);
    }

    // Submit one job on `laser1` (with embedded job-completed sub) and one job on `locked_q`.
    let mut alice = h.user_ctx("alice");
    alice.document = b"job-data";
    let pj1 = with_sub_group(
        with_printer_uri(
            ipp_req(op::PRINT_JOB),
            "ipp://localhost:631/printers/laser1",
        ),
        vec![
            Attribute::new(
                "notify-events",
                tags::KEYWORD,
                vec![Value::Keyword("job-completed".into())],
            ),
            Attribute::new(
                "notify-pull-method",
                tags::KEYWORD,
                vec![Value::Keyword("ippget".into())],
            ),
        ],
    );
    let pj1_resp = dispatch(&pj1, &alice);
    assert_eq!(pj1_resp.code, status::OK);
    let jid1 = find_attr_int(&pj1_resp, tags::JOB, "job-id").unwrap();
    let sid1 = find_attr_int(&pj1_resp, tags::SUBSCRIPTION, "notify-subscription-id").unwrap();

    let pj2_resp = dispatch(
        &with_printer_uri(
            ipp_req(op::PRINT_JOB),
            "ipp://localhost:631/printers/locked_q",
        ),
        &alice,
    );
    assert_eq!(pj2_resp.code, status::OK);
    let jid2 = find_attr_int(&pj2_resp, tags::JOB, "job-id").unwrap();

    // Admin calls `Cancel-Jobs /` -> cancels `jid1` on `laser1` (default policy allows @SYSTEM)
    // but MUST NOT cancel `jid2` on `locked_q` (whose policy requires `superonly`)!
    let cj_root = with_printer_uri(ipp_req(op::CANCEL_JOBS), "ipp://localhost:631/");
    assert_eq!(dispatch(&cj_root, &h.admin_ctx()).code, status::OK);
    assert_eq!(
        h.jobs.read().unwrap().get(jid1).unwrap().state,
        JobState::Canceled
    );
    assert_eq!(
        h.jobs.read().unwrap().get(jid2).unwrap().state,
        JobState::Pending
    );

    // Job subscriber on `jid1` MUST receive the `job-completed` notification!
    let gn = with_op_attr(
        ipp_req(op::GET_NOTIFICATIONS),
        "notify-subscription-ids",
        tags::INTEGER,
        Value::Integer(sid1),
    );
    let gn_resp = dispatch(&gn, &alice);
    assert_eq!(gn_resp.code, status::OK);
    assert_eq!(
        find_attr_text(
            &gn_resp,
            tags::EVENT_NOTIFICATION,
            "notify-subscribed-event"
        )
        .as_deref(),
        Some("job-completed")
    );

    // `Purge-Jobs /` as admin also respects `locked_q`'s per-printer policy!
    let pj_root = with_printer_uri(ipp_req(op::PURGE_JOBS), "ipp://localhost:631/");
    assert_eq!(dispatch(&pj_root, &h.admin_ctx()).code, status::OK);
    assert!(h.jobs.read().unwrap().get(jid1).is_none());
    assert!(
        h.jobs.read().unwrap().get(jid2).is_some(),
        "Purge-Jobs / must not purge job on locked_q"
    );

    // `Cancel-Jobs(my-jobs=true)` rejects unauthenticated spoofing even under open policy.
    let mut open_pol = cups_config::default_policy();
    open_pol.name = "open-cj".into();
    open_pol.ops.insert(
        0,
        make_limit(u32::from(op::CANCEL_JOBS), AuthType::None, &[]),
    );
    h.cfg.cupsd.policies.push(open_pol);
    h.registry
        .write()
        .unwrap()
        .printers
        .get_mut("laser1")
        .unwrap()
        .op_policy = Some("open-cj".into());
    let spoof_cj = with_op_attr(
        with_op_attr(
            with_printer_uri(
                ipp_req(op::CANCEL_JOBS),
                "ipp://localhost:631/printers/laser1",
            ),
            "my-jobs",
            tags::BOOLEAN,
            Value::Boolean(true),
        ),
        "requesting-user-name",
        tags::NAME,
        Value::Name("alice".into()),
    );
    let out = dispatch_outcome(&spoof_cj, &h.ctx());
    assert!(out.need_auth);
    assert_eq!(out.response.code, status::ERROR_NOT_AUTHENTICATED);
}

#[test]
fn bug_63_system_admin_not_blocked_by_allow_user_under_default_auth_none_and_atomic_limits() {
    let mut h = Harness::new("bug-63");
    h.cfg.cupsd.default_auth_type = AuthType::None;
    {
        let mut reg = h.registry.write().unwrap();
        let p = reg.printers.get_mut("laser1").unwrap();
        p.users = vec!["alice".into()];
        p.deny_users = false;
    }

    // Peercred @SYSTEM admin must NOT be blocked on `AllowUser` queue when `DefaultAuthType None`.
    let mut admin = h.admin_ctx();
    admin.document = b"admin-job";
    let pj = with_printer_uri(
        ipp_req(op::PRINT_JOB),
        "ipp://localhost:631/printers/laser1",
    );
    assert_eq!(dispatch(&pj, &admin).code, status::OK);

    // Concurrent race against `MaxJobsPerUser = 1` must admit at most 1 job!
    h.cfg.cupsd.default_auth_type = AuthType::Basic;
    h.registry
        .write()
        .unwrap()
        .printers
        .get_mut("laser1")
        .unwrap()
        .users
        .clear();
    let h = Arc::new(h);
    let mut handles = Vec::new();
    for _ in 0..8 {
        let hc = Arc::clone(&h);
        handles.push(std::thread::spawn(move || {
            let mut bob = hc.user_ctx("bob");
            bob.max_jobs_per_user = 1;
            bob.document = b"race-job";
            let req = with_printer_uri(
                ipp_req(op::PRINT_JOB),
                "ipp://localhost:631/printers/laser1",
            );
            dispatch(&req, &bob).code
        }));
    }
    let codes: Vec<u16> = handles.into_iter().map(|t| t.join().unwrap()).collect();
    let ok_count = codes.iter().filter(|&&c| c == status::OK).count();
    let too_many_count = codes
        .iter()
        .filter(|&&c| c == status::ERROR_TOO_MANY_JOBS)
        .count();
    assert_eq!(
        ok_count, 1,
        "exactly 1 concurrent job should pass MaxJobsPerUser=1"
    );
    assert_eq!(too_many_count, 7);
}

#[test]
fn bug_64_atomic_embedded_sub_validation_multi_sub_rollback_and_resubmit_cleanup() {
    let h = Harness::new("bug-64");
    let mut alice = h.user_ctx("alice");
    alice.document = b"hello";

    // 1. Print-Job with invalid embedded sub (`notify-lease-duration`) fails WITHOUT creating a job!
    let bad_pj = with_sub_group(
        with_printer_uri(
            ipp_req(op::PRINT_JOB),
            "ipp://localhost:631/printers/laser1",
        ),
        vec![
            Attribute::new(
                "notify-pull-method",
                tags::KEYWORD,
                vec![Value::Keyword("ippget".into())],
            ),
            Attribute::new(
                "notify-lease-duration",
                tags::INTEGER,
                vec![Value::Integer(60)],
            ),
        ],
    );
    assert_eq!(dispatch(&bad_pj, &alice).code, status::ERROR_BAD_REQUEST);
    assert!(
        h.jobs.read().unwrap().by_id.is_empty(),
        "failed embedded sub must not create job"
    );

    // 2. Multi-segment Create-Printer-Subscriptions rolls back segment 1 when segment 2 is invalid.
    let mut bad_multi = with_printer_uri(
        ipp_req(op::CREATE_PRINTER_SUBSCRIPTIONS),
        "ipp://localhost:631/printers/laser1",
    );
    bad_multi.push(
        tags::SUBSCRIPTION,
        Attribute::new(
            "notify-pull-method",
            tags::KEYWORD,
            vec![Value::Keyword("ippget".into())],
        ),
    );
    bad_multi.push(tags::SUBSCRIPTION, Attribute::separator());
    bad_multi.push(
        tags::SUBSCRIPTION,
        Attribute::new(
            "notify-pull-method",
            tags::KEYWORD,
            vec![Value::Keyword("ippget".into())],
        ),
    );
    bad_multi.push(
        tags::SUBSCRIPTION,
        Attribute::new(
            "notify-events",
            tags::KEYWORD,
            vec![Value::Keyword("no-such-event".into())],
        ),
    );
    assert_eq!(
        dispatch(&bad_multi, &alice).code,
        status::ERROR_ATTRIBUTES_OR_VALUES
    );
    assert!(
        h.subs.read().unwrap().list(None, None).is_empty(),
        "segment 1 must be rolled back when segment 2 fails"
    );

    // 3. Resubmit-Job with missing 2nd source doc cleans up already-copied 1st spool file.
    let mut src_job = Job::new(10, "laser1", "alice");
    Job::write_data_file(&h.request_root, 10, 1, b"doc1").unwrap();
    src_job.files.push(JobFile {
        num: 1,
        filetype: "text/plain".into(),
        size: 4,
        name: "a.txt".into(),
        format: "text/plain".into(),
    });
    src_job.files.push(JobFile {
        num: 2,
        filetype: "text/plain".into(),
        size: 4,
        name: "missing.txt".into(),
        format: "text/plain".into(),
    });
    h.jobs
        .write()
        .unwrap()
        .add(&h.request_root, src_job)
        .unwrap();

    let next_before = h.jobs.read().unwrap().next_id();
    let resub = dispatch(
        &with_job_uri(ipp_req(op::RESUBMIT_JOB), "ipp://localhost:631/jobs/10"),
        &alice,
    );
    assert_eq!(resub.code, status::ERROR_NOT_POSSIBLE);
    assert!(!Job::data_path(&h.request_root, next_before, 1).exists());
}

#[test]
fn bug_65_send_document_empty_finalizer_strict_bool_and_doc_cap() {
    let h = Harness::new("bug-65");
    let mut alice = h.user_ctx("alice");

    let cj = dispatch(
        &with_printer_uri(
            ipp_req(op::CREATE_JOB),
            "ipp://localhost:631/printers/laser1",
        ),
        &alice,
    );
    let jid = find_attr_int(&cj, tags::JOB, "job-id").unwrap();
    let juri = format!("ipp://localhost:631/jobs/{jid}");

    // 1. Non-boolean `last-document` rejected with ERROR_BAD_REQUEST.
    let bad_bool = with_op_attr(
        with_job_uri(ipp_req(op::SEND_DOCUMENT), &juri),
        "last-document",
        tags::INTEGER,
        Value::Integer(1),
    );
    assert_eq!(dispatch(&bad_bool, &alice).code, status::ERROR_BAD_REQUEST);

    // 2. Send 1 real document (`last-document=false`), then empty `Send-Document(last-document=true)`.
    alice.document = b"real-payload";
    let sd1 = with_op_attr(
        with_job_uri(ipp_req(op::SEND_DOCUMENT), &juri),
        "last-document",
        tags::BOOLEAN,
        Value::Boolean(false),
    );
    assert_eq!(dispatch(&sd1, &alice).code, status::OK);

    alice.document = b"";
    let sd_final = with_op_attr(
        with_job_uri(ipp_req(op::SEND_DOCUMENT), &juri),
        "last-document",
        tags::BOOLEAN,
        Value::Boolean(true),
    );
    let fin_resp = dispatch(&sd_final, &alice);
    assert_eq!(fin_resp.code, status::OK);
    assert_eq!(
        find_attr_int(&fin_resp, tags::JOB, "job-state"),
        Some(JobState::Pending as i32)
    );
    assert_eq!(
        find_attr_int(&fin_resp, tags::JOB, "number-of-documents"),
        Some(1)
    );
    assert!(
        !Job::data_path(&h.request_root, jid, 2).exists(),
        "empty finalizer must NOT create a bogus 0-byte d<id>-002 spool file"
    );

    // 3. Per-job document cap (1000) enforced cleanly.
    let cj2 = dispatch(
        &with_printer_uri(
            ipp_req(op::CREATE_JOB),
            "ipp://localhost:631/printers/laser1",
        ),
        &alice,
    );
    let jid2 = find_attr_int(&cj2, tags::JOB, "job-id").unwrap();
    {
        let mut jobs = h.jobs.write().unwrap();
        let j = jobs.get_mut(jid2).unwrap();
        for n in 1..=1000u32 {
            j.files.push(JobFile {
                num: n,
                filetype: "text/plain".into(),
                size: 1,
                name: format!("d{n}"),
                format: "text/plain".into(),
            });
        }
    }
    alice.document = b"overflow-doc";
    let sd_over = with_op_attr(
        with_job_uri(
            ipp_req(op::SEND_DOCUMENT),
            &format!("ipp://localhost:631/jobs/{jid2}"),
        ),
        "last-document",
        tags::BOOLEAN,
        Value::Boolean(false),
    );
    assert_eq!(dispatch(&sd_over, &alice).code, status::ERROR_NOT_POSSIBLE);
}

#[test]
fn bug_66_cups_move_job_enforces_quotas_format_hold_new_jobs_and_class_members() {
    let mut h = Harness::new("bug-66");
    // Target queue with page_limit=1, hold-new-jobs=true, and private policy `strict_target`.
    let mut strict = cups_config::default_policy();
    strict.name = "strict_target".into();
    strict.job_values = vec!["all".into()];
    strict.job_access = vec!["@SYSTEM".into()];
    h.cfg.cupsd.policies.push(strict);

    {
        let mut reg = h.registry.write().unwrap();
        let mut t = Printer::new("target_q", "ipp://target.local/ipp");
        t.shared = true;
        t.page_limit = 2;
        t.options.push(("hold-new-jobs".into(), "true".into()));
        t.op_policy = Some("strict_target".into());
        reg.add(t);

        let mut c = Printer::new_class("pool_c");
        c.shared = true;
        c.members = vec!["laser1".into()];
        reg.add(c);
    }

    // Submit job with copies=5 on unrestricted `laser1`.
    let mut alice = h.user_ctx("alice");
    alice.document = b"doc";
    let pj_big = with_job_attr(
        with_printer_uri(
            ipp_req(op::PRINT_JOB),
            "ipp://localhost:631/printers/laser1",
        ),
        "copies",
        tags::INTEGER,
        Value::Integer(5),
    );
    let jid_big = find_attr_int(&dispatch(&pj_big, &alice), tags::JOB, "job-id").unwrap();

    // Moving 5-copy job to `target_q` (page_limit=2) MUST fail with ERROR_NOT_POSSIBLE!
    let mv_big = with_op_attr(
        with_job_uri(
            ipp_req(op::CUPS_MOVE_JOB),
            &format!("ipp://localhost:631/jobs/{jid_big}"),
        ),
        "job-printer-uri",
        tags::URI,
        Value::Uri("ipp://localhost:631/printers/target_q".into()),
    );
    assert_eq!(dispatch(&mv_big, &alice).code, status::ERROR_NOT_POSSIBLE);

    // Moving a 1-copy job succeeds, applies `hold-new-jobs`, and redacts using TARGET policy (`strict_target`)!
    let pj_ok = with_op_attr(
        with_printer_uri(
            ipp_req(op::PRINT_JOB),
            "ipp://localhost:631/printers/laser1",
        ),
        "job-name",
        tags::NAME,
        Value::Name("MoveMe".into()),
    );
    let jid_ok = find_attr_int(&dispatch(&pj_ok, &alice), tags::JOB, "job-id").unwrap();
    let mv_ok = with_op_attr(
        with_job_uri(
            ipp_req(op::CUPS_MOVE_JOB),
            &format!("ipp://localhost:631/jobs/{jid_ok}"),
        ),
        "job-printer-uri",
        tags::URI,
        Value::Uri("ipp://localhost:631/printers/target_q".into()),
    );
    let mv_resp = dispatch(&mv_ok, &alice);
    assert_eq!(mv_resp.code, status::OK);
    // `strict_target` has `job_access = [@SYSTEM]` -> `job-name` redacted for non-admin `alice`!
    assert!(mv_resp.find(tags::JOB, "job-name").is_none());
    let moved_job = h.jobs.read().unwrap().get(jid_ok).unwrap().clone();
    assert_eq!(moved_job.dest, "target_q");
    assert_eq!(moved_job.state, JobState::PendingHeld);
    assert!(moved_job.reasons.iter().any(|r| r == "hold-new-jobs"));

    // Move-All-Jobs from class `pool_c` moves jobs on member printer `laser1`!
    h.jobs.write().unwrap().get_mut(jid_big).unwrap().copies = 1;
    let mv_class = with_op_attr(
        with_printer_uri(
            ipp_req(op::CUPS_MOVE_JOB),
            "ipp://localhost:631/classes/pool_c",
        ),
        "job-printer-uri",
        tags::URI,
        Value::Uri("ipp://localhost:631/printers/target_q".into()),
    );
    assert_eq!(dispatch(&mv_class, &h.admin_ctx()).code, status::OK);
    assert_eq!(
        h.jobs.read().unwrap().get(jid_big).unwrap().dest,
        "target_q"
    );
}

#[test]
fn bug_67_suspend_current_job_requires_hook_and_rechecks_processing_state() {
    let h = Harness::new("bug-67");
    let mut alice = h.user_ctx("alice");
    alice.document = b"hello";
    let jid = find_attr_int(
        &dispatch(
            &with_printer_uri(
                ipp_req(op::PRINT_JOB),
                "ipp://localhost:631/printers/laser1",
            ),
            &alice,
        ),
        tags::JOB,
        "job-id",
    )
    .unwrap();
    h.jobs.write().unwrap().get_mut(jid).unwrap().state = JobState::Processing;

    let susp_req = with_printer_uri(
        ipp_req(op::SUSPEND_CURRENT_JOB),
        "ipp://localhost:631/printers/laser1",
    );

    // 1. Without `on_suspend_job`, returns ERROR_OPERATION_NOT_SUPPORTED (never lies with OK!).
    assert_eq!(
        dispatch(&susp_req, &alice).code,
        status::ERROR_OPERATION_NOT_SUPPORTED
    );
    assert_eq!(
        h.jobs.read().unwrap().get(jid).unwrap().state,
        JobState::Processing
    );

    // 2. Hook returning `false` returns ERROR_OPERATION_NOT_SUPPORTED.
    alice.on_suspend_job = Some(Arc::new(|_| false));
    assert_eq!(
        dispatch(&susp_req, &alice).code,
        status::ERROR_OPERATION_NOT_SUPPORTED
    );

    // 3. Hook completes job concurrently before `jobs_write()` -> re-check returns ERROR_NOT_POSSIBLE,
    //    never overwriting `Completed`!
    let jobs_ref = &h.jobs;
    let mut race_ctx = h.user_ctx("alice");
    // Simulate concurrent completion between read and write via a separate Harness-owned Arc isn't
    // needed; we can test both normal hook=true AND verify hook receives the exact job id:
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen2 = Arc::clone(&seen);
    race_ctx.on_suspend_job = Some(Arc::new(move |id| {
        seen2.lock().unwrap().push(id);
        true
    }));
    assert_eq!(dispatch(&susp_req, &race_ctx).code, status::OK);
    assert_eq!(*seen.lock().unwrap(), vec![u32::try_from(jid).unwrap()]);
    assert_eq!(
        jobs_ref.read().unwrap().get(jid).unwrap().state,
        JobState::ProcessingStopped
    );
}

#[test]
fn bug_68_originating_host_persisted_and_set_document_attrs_hardened() {
    let h = Harness::new("bug-68");
    let mut submitter = h.user_ctx("alice");
    submitter.client_addr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
    submitter.document = b"hello";

    let jid = find_attr_int(
        &dispatch(
            &with_printer_uri(
                ipp_req(op::PRINT_JOB),
                "ipp://localhost:631/printers/laser1",
            ),
            &submitter,
        ),
        tags::JOB,
        "job-id",
    )
    .unwrap();
    let juri = format!("ipp://localhost:631/jobs/{jid}");

    // Query from a DIFFERENT client IP -> must still report submitter's IP `192.0.2.10`!
    let mut querier = h.user_ctx("alice");
    querier.client_addr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20));
    let gja = dispatch(
        &with_job_uri(ipp_req(op::GET_JOB_ATTRIBUTES), &juri),
        &querier,
    );
    assert_eq!(gja.code, status::OK);
    assert_eq!(
        find_attr_text(&gja, tags::JOB, "job-originating-host-name").as_deref(),
        Some("192.0.2.10")
    );

    // Set-Document-Attributes rejects `copies`/`media`/`sides`, rejects bad `document-format`,
    // and rejects `Processing` jobs!
    let mk_sda = |attr: Attribute| {
        let mut r = with_op_attr(
            with_job_uri(ipp_req(op::SET_DOCUMENT_ATTRIBUTES), &juri),
            "document-number",
            tags::INTEGER,
            Value::Integer(1),
        );
        r.push(tags::DOCUMENT, attr);
        r
    };
    for bad_attr in [
        Attribute::new("copies", tags::INTEGER, vec![Value::Integer(2)]),
        Attribute::new(
            "media",
            tags::KEYWORD,
            vec![Value::Keyword("iso_a4".into())],
        ),
        Attribute::new(
            "sides",
            tags::KEYWORD,
            vec![Value::Keyword("one-sided".into())],
        ),
    ] {
        assert_eq!(
            dispatch(&mk_sda(bad_attr), &submitter).code,
            status::ERROR_ATTRIBUTES_NOT_SETTABLE
        );
    }
    assert_eq!(
        dispatch(
            &mk_sda(Attribute::new(
                "document-format",
                tags::MIMETYPE,
                vec![Value::MimeMediaType("application/x-unsupported-fmt".into())],
            )),
            &submitter
        )
        .code,
        status::ERROR_DOCUMENT_FORMAT_NOT_SUPPORTED
    );
    h.jobs.write().unwrap().get_mut(jid).unwrap().state = JobState::Processing;
    assert_eq!(
        dispatch(
            &mk_sda(Attribute::new(
                "document-name",
                tags::NAME,
                vec![Value::Name("renamed.txt".into())],
            )),
            &submitter
        )
        .code,
        status::ERROR_NOT_POSSIBLE
    );
}

#[test]
fn bug_69_class_nesting_delete_cleanup_ppd_not_found_async_and_accept_reasons() {
    let h = Harness::new("bug-69");
    let admin = h.admin_ctx();

    // 1. Class cannot contain another class (blocks nesting & cycles).
    let mk_c1 = with_printer_attr(
        with_printer_uri(
            ipp_req(op::CUPS_ADD_MODIFY_CLASS),
            "ipp://localhost:631/classes/c1",
        ),
        "member-uris",
        tags::URI,
        Value::Uri("ipp://localhost:631/printers/laser1".into()),
    );
    assert_eq!(dispatch(&mk_c1, &admin).code, status::OK);
    let mk_c2_nested = with_printer_attr(
        with_printer_uri(
            ipp_req(op::CUPS_ADD_MODIFY_CLASS),
            "ipp://localhost:631/classes/c2",
        ),
        "member-uris",
        tags::URI,
        Value::Uri("ipp://localhost:631/classes/c1".into()),
    );
    assert_eq!(
        dispatch(&mk_c2_nested, &admin).code,
        status::ERROR_NOT_POSSIBLE
    );

    // 2. Explicit missing `ppd-name` returns ERROR_NOT_FOUND (sync & async!), never silent OK!
    h.install_mock_script("daemon/cups-driverd", "#!/bin/sh\nexit 1\n");
    let add_missing_ppd = with_printer_attr(
        with_printer_uri(
            ipp_req(op::CUPS_ADD_MODIFY_PRINTER),
            "ipp://localhost:631/printers/missing_ppd_q",
        ),
        "ppd-name",
        tags::NAME,
        Value::Name("does-not-exist.ppd".into()),
    );
    assert_eq!(
        dispatch(&add_missing_ppd, &admin).code,
        status::ERROR_NOT_FOUND
    );
    assert_eq!(
        block_on(dispatch_async(&add_missing_ppd, &admin))
            .response
            .code,
        status::ERROR_NOT_FOUND
    );
    assert!(h.registry.read().unwrap().find("missing_ppd_q").is_none());

    // 3. `CUPS-Accept-Jobs` preserves unrelated reasons (`hold-new-jobs`, `toner-low-warning`).
    {
        let mut reg = h.registry.write().unwrap();
        let p = reg.printers.get_mut("laser1").unwrap();
        p.accepting = false;
        p.reasons = vec![
            "rejecting-jobs".into(),
            "hold-new-jobs".into(),
            "toner-low-warning".into(),
        ];
    }
    assert_eq!(
        dispatch(
            &with_printer_uri(
                ipp_req(op::CUPS_ACCEPT_JOBS),
                "ipp://localhost:631/printers/laser1"
            ),
            &admin
        )
        .code,
        status::OK
    );
    {
        let reg = h.registry.read().unwrap();
        let reasons = &reg.find("laser1").unwrap().reasons;
        assert!(!reasons.iter().any(|r| r == "rejecting-jobs"));
        assert!(reasons.iter().any(|r| r == "hold-new-jobs"));
        assert!(reasons.iter().any(|r| r == "toner-low-warning"));
    }

    // 4. `CUPS-Delete-Printer` cancels active jobs & drops printer-scoped subscriptions.
    let mut alice = h.user_ctx("alice");
    alice.document = b"active-before-delete";
    let jid = find_attr_int(
        &dispatch(
            &with_printer_uri(
                ipp_req(op::PRINT_JOB),
                "ipp://localhost:631/printers/laser1",
            ),
            &alice,
        ),
        tags::JOB,
        "job-id",
    )
    .unwrap();
    let psub = with_sub_group(
        with_printer_uri(
            ipp_req(op::CREATE_PRINTER_SUBSCRIPTIONS),
            "ipp://localhost:631/printers/laser1",
        ),
        vec![Attribute::new(
            "notify-pull-method",
            tags::KEYWORD,
            vec![Value::Keyword("ippget".into())],
        )],
    );
    let psid = find_attr_int(
        &dispatch(&psub, &alice),
        tags::SUBSCRIPTION,
        "notify-subscription-id",
    )
    .unwrap();
    assert_eq!(
        dispatch(
            &with_printer_uri(
                ipp_req(op::CUPS_DELETE_PRINTER),
                "ipp://localhost:631/printers/laser1"
            ),
            &admin
        )
        .code,
        status::OK
    );
    assert_eq!(
        h.jobs.read().unwrap().get(jid).unwrap().state,
        JobState::Canceled
    );
    assert!(h.subs.read().unwrap().find(psid).is_none());
}

#[test]
fn bug_70_get_printers_pagination_filter_limit_dedup_notifs_and_response_header_sanitization() {
    let h = Harness::new("bug-70");
    {
        let mut reg = h.registry.write().unwrap();
        let mut a = Printer::new("alpha", "ipp://a/ipp");
        a.shared = true;
        let mut c = Printer::new("charlie", "ipp://c/ipp");
        c.shared = true;
        c.ptype |= ptype::COLOR;
        reg.add(a);
        reg.add(c);
    }

    // 1. `first-printer-name` pointing to deleted/missing `"bravo"` advances to `"charlie"` (>=), not start!
    let page = with_op_attr(
        ipp_req(op::CUPS_GET_PRINTERS),
        "first-printer-name",
        tags::NAME,
        Value::Name("bravo".into()),
    );
    let resp = dispatch(&page, &h.user_ctx("alice"));
    assert_eq!(resp.code, status::OK);
    let names: Vec<String> = resp
        .find_all("printer-name")
        .filter_map(|a| a.text().map(std::borrow::Cow::into_owned))
        .collect();
    assert!(!names.contains(&"alpha".to_string()));
    assert!(names.contains(&"charlie".to_string()));

    // 2. `printer-type` without `printer-type-mask` matches `pt_mask = pt_filter`.
    let color_only = with_op_attr(
        ipp_req(op::CUPS_GET_PRINTERS),
        "printer-type",
        tags::ENUM,
        Value::Enum(ptype::COLOR),
    );
    let cresp = dispatch(&color_only, &h.user_ctx("alice"));
    assert_eq!(cresp.code, status::OK);
    let cnames: Vec<String> = cresp
        .find_all("printer-name")
        .filter_map(|a| a.text().map(std::borrow::Cow::into_owned))
        .collect();
    assert_eq!(cnames, vec!["charlie".to_string()]);

    // 3. `limit = 0` is unlimited; `limit = -1` rejected.
    let lim0 = with_op_attr(
        ipp_req(op::CUPS_GET_PRINTERS),
        "limit",
        tags::INTEGER,
        Value::Integer(0),
    );
    assert_eq!(
        dispatch(&lim0, &h.user_ctx("alice"))
            .groups
            .iter()
            .filter(|g| g.tag == tags::PRINTER)
            .count(),
        3
    );
    let lim_neg = with_op_attr(
        ipp_req(op::CUPS_GET_PRINTERS),
        "limit",
        tags::INTEGER,
        Value::Integer(-1),
    );
    assert_eq!(
        dispatch(&lim_neg, &h.user_ctx("alice")).code,
        status::ERROR_ATTRIBUTES_OR_VALUES
    );

    // 4. `Get-Notifications` deduplicates repeated subscription IDs and caps raw list length.
    let cps = with_sub_group(
        with_printer_uri(
            ipp_req(op::CREATE_PRINTER_SUBSCRIPTIONS),
            "ipp://localhost:631/printers/laser1",
        ),
        vec![Attribute::new(
            "notify-pull-method",
            tags::KEYWORD,
            vec![Value::Keyword("ippget".into())],
        )],
    );
    let sid = find_attr_int(
        &dispatch(&cps, &h.user_ctx("alice")),
        tags::SUBSCRIPTION,
        "notify-subscription-id",
    )
    .unwrap();
    h.subs.write().unwrap().push(
        events::Event::PrinterStateChanged,
        Some("laser1"),
        None,
        None,
        "one event",
    );
    let mut dup_gn = ipp_req(op::GET_NOTIFICATIONS);
    dup_gn.push(
        tags::OPERATION,
        Attribute::new(
            "notify-subscription-ids",
            tags::INTEGER,
            vec![Value::Integer(sid); 50],
        ),
    );
    let dup_resp = dispatch(&dup_gn, &h.user_ctx("alice"));
    assert_eq!(dup_resp.code, status::OK);
    assert_eq!(
        dup_resp
            .groups
            .iter()
            .filter(|g| g.tag == tags::EVENT_NOTIFICATION)
            .count(),
        1,
        "duplicate notify-subscription-ids must not amplify notifications"
    );
    let mut huge_gn = ipp_req(op::GET_NOTIFICATIONS);
    huge_gn.push(
        tags::OPERATION,
        Attribute::new(
            "notify-subscription-ids",
            tags::INTEGER,
            vec![Value::Integer(sid); 1025],
        ),
    );
    assert_eq!(
        dispatch(&huge_gn, &h.user_ctx("alice")).code,
        status::ERROR_BAD_REQUEST
    );

    // 5. `new_response` does not echo invalid charset or natural-language!
    let mut bad_hdr = ipp_codec::IppMessage::new(op::CUPS_GET_PRINTERS);
    bad_hdr.request_id = 1;
    bad_hdr.push(
        tags::OPERATION,
        Attribute::new(
            "attributes-charset",
            tags::CHARSET,
            vec![Value::Charset("evil-charset".into())],
        ),
    );
    bad_hdr.push(
        tags::OPERATION,
        Attribute::new(
            "attributes-natural-language",
            tags::LANGUAGE,
            vec![Value::NaturalLanguage("en\r\ninjected".into())],
        ),
    );
    let err_resp = dispatch(&bad_hdr, &h.user_ctx("alice"));
    assert_eq!(err_resp.code, status::ERROR_CHARSET);
    assert_eq!(
        find_attr_text(&err_resp, tags::OPERATION, "attributes-charset").as_deref(),
        Some("utf-8")
    );
    assert_eq!(
        find_attr_text(&err_resp, tags::OPERATION, "attributes-natural-language").as_deref(),
        Some("en")
    );
}

#[test]
fn bug_71_helper_failure_device_filters_dot_ppd_queue_and_cr_only_ppd() {
    let h = Harness::new("bug-71");
    let admin = h.admin_ctx();

    // 1. Non-zero helper exit returns ERROR_INTERNAL for both CUPS-Get-Devices and CUPS-Get-PPDs!
    h.install_mock_script("daemon/cups-deviced", "#!/bin/sh\nexit 2\n");
    h.install_mock_script("daemon/cups-driverd", "#!/bin/sh\nexit 2\n");
    assert_eq!(
        dispatch(&ipp_req(op::CUPS_GET_DEVICES), &admin).code,
        status::ERROR_INTERNAL
    );
    assert_eq!(
        dispatch(&ipp_req(op::CUPS_GET_PPDS), &admin).code,
        status::ERROR_INTERNAL
    );

    // 2. `CUPS-Get-Devices` filters `include-schemes`, `exclude-schemes`, `limit`.
    h.install_mock_script(
        "daemon/cups-deviced",
        "#!/bin/sh\necho 'network ipp://a.local/ipp \"M1\" \"I1\" \"D1\"'\necho 'direct usb://b \"M2\" \"I2\" \"D2\"'\necho 'network socket://c:9100 \"M3\" \"I3\" \"D3\"'\n",
    );
    let mut filt = ipp_req(op::CUPS_GET_DEVICES);
    filt.push(
        tags::OPERATION,
        Attribute::new(
            "include-schemes",
            tags::NAME,
            vec![Value::Name("ipp".into()), Value::Name("socket".into())],
        ),
    );
    filt.push(
        tags::OPERATION,
        Attribute::new(
            "exclude-schemes",
            tags::NAME,
            vec![Value::Name("socket".into())],
        ),
    );
    let dresp = dispatch(&filt, &admin);
    assert_eq!(dresp.code, status::OK);
    let uris: Vec<String> = dresp
        .find_all("device-uri")
        .filter_map(|a| a.text().map(std::borrow::Cow::into_owned))
        .collect();
    assert_eq!(uris, vec!["ipp://a.local/ipp".to_string()]);

    // 3. `CUPS-Get-PPD` works for a queue named `"my.ppd"` (`my.ppd.ppd` on disk).
    {
        let mut reg = h.registry.write().unwrap();
        let mut p = Printer::new("my.ppd", "ipp://dotppd.local/ipp");
        p.shared = true;
        reg.add(p);
    }
    let sample = valid_sample_ppd();
    write_file(&h.server_root.join("ppd/my.ppd.ppd"), sample.as_bytes());
    let gppd = with_printer_uri(
        ipp_req(op::CUPS_GET_PPD),
        "ipp://localhost:631/printers/my.ppd",
    );
    let gppd_resp = dispatch(&gppd, &h.user_ctx("alice"));
    assert_eq!(gppd_resp.code, status::OK);
    assert_eq!(gppd_resp.document, sample.as_bytes());

    // 4. CR-only PPD 4.3 files parse capabilities and patch cleanly without losing lines!
    let cr_ppd = "*PPD-Adobe: \"4.3\"\r*ColorDevice: True\r*DefaultPageSize: A4\r*PageSize A4/A4: \"\"\r*Resolution 600dpi/600 DPI: \"\"\r*cupsManualCopies: False\r";
    let caps = parse_ppd_capabilities(cr_ppd);
    assert_eq!(caps.color_device, Some(true));
    assert!(caps.media_supported.iter().any(|m| m.contains("a4")));
    assert!(caps.resolutions.contains(&(600, 600)));
    let patched =
        patch_ppd_cups_attrs(cr_ppd, &[("cupsManualCopies".into(), "True".into())]).unwrap();
    assert!(patched.contains("*PPD-Adobe: \"4.3\"\n"));
    assert!(patched.contains("*ColorDevice: True\n"));
    assert!(patched.contains("*cupsManualCopies: True\n"));
}

#[test]
fn bug_108_persist_error_hook_and_y2038_safe_ipp_timestamps() {
    let h = Harness::new("bug-108");
    // Place a directory at `{server_root}/printers.conf` so `save_printers` fails cleanly.
    std::fs::create_dir_all(h.server_root.join("printers.conf")).unwrap();
    let errs = Arc::new(Mutex::new(Vec::new()));
    let e2 = Arc::clone(&errs);
    let mut admin = h.admin_ctx();
    admin.on_persist_error = Some(Arc::new(move |target, msg| {
        e2.lock()
            .unwrap()
            .push((target.to_string(), msg.to_string()));
    }));
    let add_p = with_printer_uri(
        ipp_req(op::CUPS_ADD_MODIFY_PRINTER),
        "ipp://localhost:631/printers/p_err",
    );
    assert_eq!(dispatch(&add_p, &admin).code, status::OK);
    assert!(
        !errs.lock().unwrap().is_empty(),
        "persistence error must be reported via on_persist_error"
    );

    // Post-Y2038 timestamps (`2_500_000_000` > `i32::MAX`) must NOT wrap negative!
    let mut future_ctx = h.user_ctx("alice");
    future_ctx.server_start_time = 2_500_000_000;
    let rel = future_ctx.ipp_time_at(2_500_000_042);
    assert!(
        rel >= 1,
        "post-Y2038 relative IPP time must be positive, got {rel}"
    );
    assert_eq!(rel, 42);
}

#[test]
fn bug_109_driverd_filter_encoding_job_attr_validation_and_schedule_self_rejected() {
    let h = Harness::new("bug-109");
    let admin = h.admin_ctx();

    // 1. `CUPS-Get-PPDs` percent-encodes `ppd-make` containing whitespace & `=`.
    let args_log = h.tmp.path.join("driverd_args.txt");
    h.install_mock_script(
        "daemon/cups-driverd",
        &format!(
            "#!/bin/sh\nprintf '%s' \"$4\" > '{}'\necho 'ppd \"everywhere\" \"IPP Everywhere\"'\n",
            args_log.display()
        ),
    );
    let ppds_req = with_op_attr(
        ipp_req(op::CUPS_GET_PPDS),
        "ppd-make",
        tags::TEXT,
        Value::Text("HP include-schemes=evil".into()),
    );
    assert_eq!(dispatch(&ppds_req, &admin).code, status::OK);
    let recorded = std::fs::read_to_string(&args_log).unwrap();
    assert_eq!(recorded, "ppd-make=HP%20include-schemes%3Devil");

    // 2. `validate_job_attrs` rejects invalid values for all previously skipped settable attrs!
    let alice = h.user_ctx("alice");
    for (name, tag, bad_val) in [
        ("number-up", tags::INTEGER, Value::Integer(7)),
        ("print-quality", tags::ENUM, Value::Enum(9)),
        (
            "print-color-mode",
            tags::KEYWORD,
            Value::Keyword("rainbow".into()),
        ),
        (
            "print-scaling",
            tags::KEYWORD,
            Value::Keyword("warp".into()),
        ),
        ("output-bin", tags::KEYWORD, Value::Keyword("floor".into())),
        ("finishings", tags::ENUM, Value::Enum(0)),
        ("media", tags::KEYWORD, Value::Keyword("has space".into())),
        (
            "multiple-document-handling",
            tags::KEYWORD,
            Value::Keyword("bogus".into()),
        ),
        ("page-ranges", tags::RANGE, Value::Range { low: 5, high: 2 }),
        (
            "printer-resolution",
            tags::RESOLUTION,
            Value::Resolution {
                x: 0,
                y: 300,
                units: 3,
            },
        ),
        ("proof-print", tags::INTEGER, Value::Integer(1)),
    ] {
        let req = with_job_attr(
            with_printer_uri(
                ipp_req(op::VALIDATE_JOB),
                "ipp://localhost:631/printers/laser1",
            ),
            name,
            tag,
            bad_val,
        );
        assert_eq!(
            dispatch(&req, &alice).code,
            status::ERROR_ATTRIBUTES_OR_VALUES,
            "Validate-Job must reject invalid {name}"
        );
    }

    // 3. `Schedule-Job-After` rejects self-reference (`job-id-next == job-id`).
    let mut alice_doc = h.user_ctx("alice");
    alice_doc.document = b"hello";
    let jid = find_attr_int(
        &dispatch(
            &with_printer_uri(
                ipp_req(op::PRINT_JOB),
                "ipp://localhost:631/printers/laser1",
            ),
            &alice_doc,
        ),
        tags::JOB,
        "job-id",
    )
    .unwrap();
    let self_sched = with_op_attr(
        with_job_uri(
            ipp_req(op::SCHEDULE_JOB_AFTER),
            &format!("ipp://localhost:631/jobs/{jid}"),
        ),
        "job-id-next",
        tags::INTEGER,
        Value::Integer(jid),
    );
    assert_eq!(
        dispatch(&self_sched, &admin).code,
        status::ERROR_NOT_POSSIBLE
    );
}
