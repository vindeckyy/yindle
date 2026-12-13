#![allow(clippy::too_many_lines)]

mod common;

use common::{
    block_on, find_attr_int, find_attr_text, ipp_req, valid_sample_ppd, with_job_attr,
    with_job_uri, with_op_attr, with_printer_attr, with_printer_uri, with_sub_group, write_file,
    Harness, HookRecorder,
};
use cups_config::{
    AuthLevel, AuthType, Encryption, Location, OrderType, Policy, PolicyOp, Satisfy,
};
use ipp_codec::{ops::op, ops::status, tags, Attribute, Value};
use job::JobState;
use ops::{dispatch, dispatch_async, dispatch_outcome};
use printer::Printer;
use std::net::{IpAddr, Ipv4Addr};

fn submit_job(h: &Harness, user: &str, title: &str) -> i32 {
    let req = with_op_attr(
        with_op_attr(
            with_printer_uri(
                ipp_req(op::PRINT_JOB),
                "ipp://localhost:631/printers/laser1",
            ),
            "job-name",
            tags::NAME,
            Value::Name(title.into()),
        ),
        "requesting-user-name",
        tags::NAME,
        Value::Name(user.into()),
    );
    let mut ctx = h.user_ctx(user);
    ctx.document = b"hello world";
    let resp = dispatch(&req, &ctx);
    assert_eq!(resp.code, status::OK);
    find_attr_int(&resp, tags::JOB, "job-id").expect("job-id")
}

#[test]
fn anonymous_caller_denied_with_need_auth_across_admin_and_owner_ops() {
    let h = Harness::new("anon-authz");
    let jid = submit_job(&h, "alice", "Secret Payroll");

    // Create a subscription owned by alice too.
    let sub_req = with_sub_group(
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
                "notify-events",
                tags::KEYWORD,
                vec![Value::Keyword("all".into())],
            ),
        ],
    );
    let sub_resp = dispatch(&sub_req, &h.user_ctx("alice"));
    assert_eq!(sub_resp.code, status::OK);
    let sid = find_attr_int(&sub_resp, tags::SUBSCRIPTION, "notify-subscription-id").unwrap();

    // Anonymous caller attempting spoofing via `requesting-user-name = alice`
    // and `ctx.requesting_user = Some("admin")` MUST STILL BE DENIED!
    let mut anon = h.ctx();
    anon.username = None;
    anon.requesting_user = Some("admin".into());
    let hooks = HookRecorder::attach(&mut anon);

    let admin_and_owner_reqs = vec![
        with_printer_uri(
            ipp_req(op::CUPS_ADD_MODIFY_PRINTER),
            "ipp://localhost:631/printers/newp",
        ),
        with_printer_uri(
            ipp_req(op::CUPS_DELETE_PRINTER),
            "ipp://localhost:631/printers/laser1",
        ),
        with_printer_uri(
            ipp_req(op::CUPS_ADD_MODIFY_CLASS),
            "ipp://localhost:631/classes/cls1",
        ),
        with_printer_uri(
            ipp_req(op::CUPS_DELETE_CLASS),
            "ipp://localhost:631/classes/cls1",
        ),
        with_printer_uri(
            ipp_req(op::CUPS_SET_DEFAULT),
            "ipp://localhost:631/printers/laser1",
        ),
        with_printer_attr(
            ipp_req(op::CUPS_CREATE_LOCAL_PRINTER),
            "printer-name",
            tags::NAME,
            Value::Name("loc1".into()),
        ),
        ipp_req(op::CUPS_GET_DEVICES),
        with_printer_uri(
            ipp_req(op::PAUSE_PRINTER),
            "ipp://localhost:631/printers/laser1",
        ),
        with_printer_uri(
            ipp_req(op::RESUME_PRINTER),
            "ipp://localhost:631/printers/laser1",
        ),
        with_printer_uri(
            ipp_req(op::HOLD_NEW_JOBS),
            "ipp://localhost:631/printers/laser1",
        ),
        with_printer_uri(
            ipp_req(op::RELEASE_HELD_NEW_JOBS),
            "ipp://localhost:631/printers/laser1",
        ),
        with_printer_uri(
            ipp_req(op::SET_PRINTER_ATTRIBUTES),
            "ipp://localhost:631/printers/laser1",
        ),
        with_printer_uri(
            ipp_req(op::CUPS_ACCEPT_JOBS),
            "ipp://localhost:631/printers/laser1",
        ),
        with_printer_uri(
            ipp_req(op::CUPS_REJECT_JOBS),
            "ipp://localhost:631/printers/laser1",
        ),
        with_printer_uri(
            ipp_req(op::CANCEL_JOBS),
            "ipp://localhost:631/printers/laser1",
        ),
        with_op_attr(
            ipp_req(op::CANCEL_MY_JOBS),
            "requesting-user-name",
            tags::NAME,
            Value::Name("alice".into()),
        ),
        ipp_req(op::PURGE_JOBS),
        with_job_uri(
            ipp_req(op::CUPS_GET_DOCUMENT),
            &format!("ipp://localhost:631/jobs/{jid}"),
        ),
        with_job_uri(
            ipp_req(op::CANCEL_JOB),
            &format!("ipp://localhost:631/jobs/{jid}"),
        ),
        with_job_uri(
            ipp_req(op::HOLD_JOB),
            &format!("ipp://localhost:631/jobs/{jid}"),
        ),
        with_job_uri(
            ipp_req(op::RELEASE_JOB),
            &format!("ipp://localhost:631/jobs/{jid}"),
        ),
        with_job_uri(
            ipp_req(op::RESTART_JOB),
            &format!("ipp://localhost:631/jobs/{jid}"),
        ),
        with_job_uri(
            ipp_req(op::REPROCESS_JOB),
            &format!("ipp://localhost:631/jobs/{jid}"),
        ),
        with_job_uri(
            ipp_req(op::RESUBMIT_JOB),
            &format!("ipp://localhost:631/jobs/{jid}"),
        ),
        with_job_uri(
            ipp_req(op::PROMOTE_JOB),
            &format!("ipp://localhost:631/jobs/{jid}"),
        ),
        with_job_uri(
            ipp_req(op::SCHEDULE_JOB_AFTER),
            &format!("ipp://localhost:631/jobs/{jid}"),
        ),
        with_job_uri(
            ipp_req(op::SET_JOB_ATTRIBUTES),
            &format!("ipp://localhost:631/jobs/{jid}"),
        ),
        with_job_uri(
            ipp_req(op::CUPS_AUTHENTICATE_JOB),
            &format!("ipp://localhost:631/jobs/{jid}"),
        ),
        with_op_attr(
            with_job_uri(
                ipp_req(op::SEND_DOCUMENT),
                &format!("ipp://localhost:631/jobs/{jid}"),
            ),
            "last-document",
            tags::BOOLEAN,
            Value::Boolean(true),
        ),
        with_op_attr(
            with_op_attr(
                with_job_uri(
                    ipp_req(op::SEND_URI),
                    &format!("ipp://localhost:631/jobs/{jid}"),
                ),
                "document-uri",
                tags::URI,
                Value::Uri("http://example.com/a.pdf".into()),
            ),
            "last-document",
            tags::BOOLEAN,
            Value::Boolean(true),
        ),
        with_op_attr(
            with_job_uri(
                ipp_req(op::CUPS_MOVE_JOB),
                &format!("ipp://localhost:631/jobs/{jid}"),
            ),
            "job-printer-uri",
            tags::URI,
            Value::Uri("ipp://localhost:631/printers/laser1".into()),
        ),
        with_op_attr(
            with_job_uri(
                ipp_req(op::CANCEL_DOCUMENT),
                &format!("ipp://localhost:631/jobs/{jid}"),
            ),
            "document-number",
            tags::INTEGER,
            Value::Integer(1),
        ),
        with_op_attr(
            with_job_uri(
                ipp_req(op::SET_DOCUMENT_ATTRIBUTES),
                &format!("ipp://localhost:631/jobs/{jid}"),
            ),
            "document-number",
            tags::INTEGER,
            Value::Integer(1),
        ),
        with_op_attr(
            ipp_req(op::RENEW_SUBSCRIPTION),
            "notify-subscription-id",
            tags::INTEGER,
            Value::Integer(sid),
        ),
        with_op_attr(
            ipp_req(op::CANCEL_SUBSCRIPTION),
            "notify-subscription-id",
            tags::INTEGER,
            Value::Integer(sid),
        ),
        with_op_attr(
            ipp_req(op::GET_NOTIFICATIONS),
            "notify-subscription-ids",
            tags::INTEGER,
            Value::Integer(sid),
        ),
    ];

    for mut req in admin_and_owner_reqs {
        // Inject spoofed requesting-user-name="alice" on every single op!
        if req.find(tags::OPERATION, "requesting-user-name").is_none() {
            req = with_op_attr(
                req,
                "requesting-user-name",
                tags::NAME,
                Value::Name("alice".into()),
            );
        }
        let out = dispatch_outcome(&req, &anon);
        assert_eq!(
            out.response.code,
            status::ERROR_NOT_AUTHENTICATED,
            "op {} must reject anonymous caller with NOT_AUTHENTICATED",
            op::name(req.code)
        );
        assert!(
            out.need_auth,
            "op {} must set need_auth=true",
            op::name(req.code)
        );
        assert!(out.auth_type.is_some());
    }
    assert!(
        !hooks.audits.lock().unwrap().is_empty(),
        "auth denials must emit audit records"
    );

    // Now test an authenticated NON-owner ("bob") trying to access alice's job/sub
    // -> must get FORBIDDEN (need_auth=false), NOT allowed!
    let bob = h.user_ctx("bob");
    for code in [
        op::CUPS_GET_DOCUMENT,
        op::CANCEL_JOB,
        op::HOLD_JOB,
        op::SET_JOB_ATTRIBUTES,
        op::CUPS_AUTHENTICATE_JOB,
        op::CANCEL_DOCUMENT,
        op::SET_DOCUMENT_ATTRIBUTES,
        op::RESUBMIT_JOB,
    ] {
        let mut req = with_job_uri(ipp_req(code), &format!("ipp://localhost:631/jobs/{jid}"));
        if code == op::CANCEL_DOCUMENT || code == op::SET_DOCUMENT_ATTRIBUTES {
            req = with_op_attr(req, "document-number", tags::INTEGER, Value::Integer(1));
        }
        let out = dispatch_outcome(&req, &bob);
        assert_eq!(
            out.response.code,
            status::ERROR_FORBIDDEN,
            "bob must be FORBIDDEN on alice's job for {}",
            op::name(code)
        );
        assert!(!out.need_auth);
    }

    // Bob trying to spoof Cancel-My-Jobs for alice -> FORBIDDEN!
    let spoof_cancel = with_op_attr(
        ipp_req(op::CANCEL_MY_JOBS),
        "requesting-user-name",
        tags::NAME,
        Value::Name("alice".into()),
    );
    assert_eq!(
        dispatch_outcome(&spoof_cancel, &bob).response.code,
        status::ERROR_FORBIDDEN
    );

    // Owner alice CAN read her own document via CUPS-Get-Document!
    let get_doc = with_job_uri(
        ipp_req(op::CUPS_GET_DOCUMENT),
        &format!("ipp://localhost:631/jobs/{jid}"),
    );
    let doc_resp = dispatch(&get_doc, &h.user_ctx("alice"));
    assert_eq!(doc_resp.code, status::OK);
    assert_eq!(doc_resp.document, b"hello world");
}

#[test]
fn host_header_cannot_bypass_hostname_acl_and_encryption_upgrade_signaled() {
    let mut h = Harness::new("host-acl-tls");

    // Policy requiring hostname `trusted.corp` + TLS encryption on Get-Printer-Attributes.
    let mut loc = Location::new("<policy>");
    loc.order = OrderType::Deny; // Order allow,deny
    loc.allow
        .push(cups_config::HostMask::parse_one("trusted.corp").unwrap());
    loc.encryption = Encryption::Required;
    loc.satisfy = Satisfy::All;
    loc.auth_level = AuthLevel::Anon;

    let pol = Policy {
        name: "strict-tls".into(),
        ops: vec![PolicyOp {
            op: op::ANY_OPERATION,
            loc,
        }],
        job_access: vec!["@OWNER".into(), "@SYSTEM".into()],
        job_values: vec!["default".into()],
        sub_access: vec!["@OWNER".into(), "@SYSTEM".into()],
        sub_values: vec!["default".into()],
    };
    h.cfg.cupsd.policies.push(pol);
    h.registry
        .write()
        .unwrap()
        .find_mut("laser1")
        .unwrap()
        .op_policy = Some("strict-tls".into());

    let req = with_printer_uri(
        ipp_req(op::GET_PRINTER_ATTRIBUTES),
        "ipp://trusted.corp:631/printers/laser1",
    );

    // 1. Allowed host on unencrypted transport -> UpgradeRequired!
    let mut ctx = h.ctx();
    ctx.client_addr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10));
    ctx.hostname = "trusted.corp".into(); // attacker HTTP Host header!
    ctx.peer_host = Some("trusted.corp".into());
    ctx.is_encrypted = false;
    let out = dispatch_outcome(&req, &ctx);
    assert_eq!(out.response.code, status::ERROR_CUPS_UPGRADE_REQUIRED);
    assert!(out.upgrade_required);

    // 2. Encrypted, attacker sets HTTP Host: trusted.corp, peer_host is None -> STILL FORBIDDEN!
    ctx.peer_host = None;
    ctx.is_encrypted = true;
    let out = dispatch_outcome(&req, &ctx);
    assert_eq!(out.response.code, status::ERROR_FORBIDDEN);
    assert!(!out.upgrade_required);

    // 3. Verified peer_host = "trusted.corp" + encrypted -> ALLOWED!
    ctx.peer_host = Some("trusted.corp".into());
    let out = dispatch_outcome(&req, &ctx);
    assert_eq!(out.response.code, status::OK);
}

#[test]
fn policy_resolution_order_and_fail_closed_when_missing() {
    let mut h = Harness::new("policy-order");

    // Add a custom policy "corp-default" that requires @SYSTEM for Print-Job.
    let mut admin_only = Location::new("<policy>");
    admin_only.order = OrderType::Allow;
    admin_only.auth_level = AuthLevel::User;
    admin_only.auth_type = AuthType::Basic;
    admin_only.names = vec!["@SYSTEM".into()];

    let mut pol = cups_config::default_policy();
    pol.name = "corp-default".into();
    pol.ops.insert(
        0,
        PolicyOp {
            op: u32::from(op::PRINT_JOB),
            loc: admin_only,
        },
    );
    h.cfg.cupsd.policies.push(pol);
    h.cfg.cupsd.default_policy = Some("corp-default".into());

    let req = with_printer_uri(
        ipp_req(op::PRINT_JOB),
        "ipp://localhost:631/printers/laser1",
    );
    // Anonymous fails under DefaultPolicy = "corp-default" (not hardcoded "default"!).
    let mut anon = h.ctx();
    anon.document = b"test";
    let out = dispatch_outcome(&req, &anon);
    assert_eq!(out.response.code, status::ERROR_NOT_AUTHENTICATED);
    assert!(out.need_auth);

    // Admin succeeds under "corp-default".
    let mut admin = h.admin_ctx();
    admin.document = b"test";
    assert_eq!(dispatch(&req, &admin).code, status::OK);

    // Per-printer op_policy overrides DefaultPolicy back to "default" (allowing anonymous Print-Job).
    h.registry
        .write()
        .unwrap()
        .find_mut("laser1")
        .unwrap()
        .op_policy = Some("default".into());
    assert_eq!(dispatch(&req, &anon).code, status::OK);

    // Missing/unknown policy fails CLOSED (Forbidden).
    h.registry
        .write()
        .unwrap()
        .find_mut("laser1")
        .unwrap()
        .op_policy = Some("nonexistent-policy".into());
    assert_eq!(dispatch(&req, &admin).code, status::ERROR_FORBIDDEN);
}

#[test]
fn job_and_subscription_private_values_enforcement() {
    let mut h = Harness::new("privacy-redaction");
    let jid = submit_job(&h, "alice", "Top Secret Merger");

    // Create a subscription owned by alice with user_data.
    let sub_req = with_sub_group(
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
                "notify-events",
                tags::KEYWORD,
                vec![Value::Keyword("job-created".into())],
            ),
            Attribute::new(
                "notify-user-data",
                tags::STRING,
                vec![Value::OctetString(b"secret-cookie".to_vec())],
            ),
        ],
    );
    let sub_resp = dispatch(&sub_req, &h.user_ctx("alice"));
    let sid = find_attr_int(&sub_resp, tags::SUBSCRIPTION, "notify-subscription-id").unwrap();

    // 1. Bob (non-owner, non-@SYSTEM) calls Get-Job-Attributes: private attrs redacted!
    let job_req = with_job_uri(
        ipp_req(op::GET_JOB_ATTRIBUTES),
        &format!("ipp://localhost:631/jobs/{jid}"),
    );
    let bob_resp = dispatch(&job_req, &h.user_ctx("bob"));
    assert_eq!(bob_resp.code, status::OK);
    assert!(bob_resp.find(tags::JOB, "job-id").is_some());
    assert!(bob_resp.find(tags::JOB, "job-name").is_none());
    assert!(bob_resp
        .find(tags::JOB, "job-originating-user-name")
        .is_none());
    assert!(bob_resp
        .find(tags::JOB, "job-originating-host-name")
        .is_none());

    // 2. Owner alice sees private attributes.
    let alice_resp = dispatch(&job_req, &h.user_ctx("alice"));
    assert!(alice_resp.find(tags::JOB, "job-name").is_some());
    assert!(alice_resp
        .find(tags::JOB, "job-originating-user-name")
        .is_some());

    // 3. @SYSTEM admin sees private attributes.
    let admin_resp = dispatch(&job_req, &h.admin_ctx());
    assert!(admin_resp.find(tags::JOB, "job-name").is_some());

    // 4. Bob calls Get-Subscription-Attributes: private sub attrs redacted!
    let sreq = with_op_attr(
        ipp_req(op::GET_SUBSCRIPTION_ATTRIBUTES),
        "notify-subscription-id",
        tags::INTEGER,
        Value::Integer(sid),
    );
    let bob_sub = dispatch(&sreq, &h.user_ctx("bob"));
    assert_eq!(bob_sub.code, status::OK);
    assert!(bob_sub
        .find(tags::SUBSCRIPTION, "notify-subscription-id")
        .is_some());
    assert!(bob_sub
        .find(tags::SUBSCRIPTION, "notify-user-data")
        .is_none());
    assert!(bob_sub
        .find(tags::SUBSCRIPTION, "notify-subscriber-user-name")
        .is_none());
    assert!(bob_sub.find(tags::SUBSCRIPTION, "notify-events").is_none());

    // Owner sees subscription private attrs.
    let alice_sub = dispatch(&sreq, &h.user_ctx("alice"));
    assert!(alice_sub
        .find(tags::SUBSCRIPTION, "notify-user-data")
        .is_some());

    // 5. Test `JobPrivateValues all` + `JobPrivateAccess @auditors` / `charlie` / `none` / `all` / `default`.
    let pol = &mut h.cfg.cupsd.policies[0];
    pol.job_values = vec!["all".into()];
    pol.job_access = vec!["@auditors".into(), "charlie".into()];
    let mut auditor = h.user_ctx("dave");
    auditor.user_groups = vec!["auditors".into()];
    assert!(dispatch(&job_req, &auditor)
        .find(tags::JOB, "copies")
        .is_some());
    assert!(dispatch(&job_req, &h.user_ctx("charlie"))
        .find(tags::JOB, "copies")
        .is_some());
    let bob_all = dispatch(&job_req, &h.user_ctx("bob"));
    assert!(bob_all.find(tags::JOB, "job-id").is_some()); // core kept
    assert!(bob_all.find(tags::JOB, "copies").is_none()); // redacted under `all`

    // Test `JobPrivateValues none` & `JobPrivateAccess all` & `default` & `none`.
    h.cfg.cupsd.policies[0].job_values = vec!["none".into()];
    assert!(dispatch(&job_req, &h.user_ctx("bob"))
        .find(tags::JOB, "job-name")
        .is_some());

    h.cfg.cupsd.policies[0].job_values = vec!["default".into()];
    h.cfg.cupsd.policies[0].job_access = vec!["none".into(), "default".into()];
    assert!(dispatch(&job_req, &h.user_ctx("alice"))
        .find(tags::JOB, "job-name")
        .is_some());
    assert!(dispatch(&job_req, &h.user_ctx("bob"))
        .find(tags::JOB, "job-name")
        .is_none());

    h.cfg.cupsd.policies[0].job_access = vec!["all".into()];
    assert!(dispatch(&job_req, &h.user_ctx("bob"))
        .find(tags::JOB, "job-name")
        .is_some());

    // CRYPTO-20: Empty access list defaults to @OWNER @SYSTEM; empty values
    // fails closed like "default" (redacts job-name for non-owner bob, visible to owner alice).
    h.cfg.cupsd.policies[0].job_access = Vec::new();
    h.cfg.cupsd.policies[0].job_values = Vec::new();
    assert!(dispatch(&job_req, &h.user_ctx("bob"))
        .find(tags::JOB, "job-name")
        .is_none());
    assert!(dispatch(&job_req, &h.user_ctx("alice"))
        .find(tags::JOB, "job-name")
        .is_some());
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn device_uri_credentials_redacted_across_all_ipp_responses() {
    let h = Harness::new("h1-redact-device-uri");
    let admin = h.admin_ctx();

    // Configure queue with embedded credentials via CUPS-Add-Modify-Printer.
    let add_req = with_printer_attr(
        with_printer_uri(
            ipp_req(op::CUPS_ADD_MODIFY_PRINTER),
            "ipp://localhost:631/printers/cred_q",
        ),
        "device-uri",
        tags::URI,
        Value::Uri("ipp://alice:secret@host/ipp/print".into()),
    );
    assert_eq!(dispatch(&add_req, &admin).code, status::OK);

    // Raw device-uri must remain stored in Registry for backend execution.
    assert_eq!(
        h.registry
            .read()
            .unwrap()
            .find("cred_q")
            .expect("cred_q added")
            .device_uri,
        "ipp://alice:secret@host/ipp/print"
    );

    // Also add a non-`://` device-uri without make-and-model to ensure
    // `printer-make-and-model` fallback emits only the scheme (`"custom"`).
    h.add_printer("custom_q", "custom:other:pw@host/p");

    // Set `cred_q` as default printer and add a class referencing it.
    let set_def = with_printer_uri(
        ipp_req(op::CUPS_SET_DEFAULT),
        "ipp://localhost:631/printers/cred_q",
    );
    assert_eq!(dispatch(&set_def, &admin).code, status::OK);

    let mut add_cls = with_printer_uri(
        ipp_req(op::CUPS_ADD_MODIFY_CLASS),
        "ipp://localhost:631/classes/cred_cls",
    );
    add_cls.push(
        tags::PRINTER,
        Attribute::new(
            "member-uris",
            tags::URI,
            vec![Value::Uri("ipp://localhost:631/printers/cred_q".into())],
        ),
    );
    assert_eq!(dispatch(&add_cls, &admin).code, status::OK);
    // Even if a class struct ever carried a device_uri, Get-Classes /
    // Get-Printer-Attributes must redact it.
    h.registry
        .write()
        .unwrap()
        .find_mut("cred_cls")
        .unwrap()
        .device_uri = "ipp://alice:secret@host/ipp/print".into();

    let callers = [h.ctx(), h.user_ctx("bob"), h.admin_ctx()];

    for ctx in &callers {
        // 1. Get-Printer-Attributes (omitted, all, printer-description, device-uri).
        for ra in [
            None,
            Some("all"),
            Some("printer-description"),
            Some("device-uri"),
        ] {
            for uri in [
                "ipp://localhost:631/printers/cred_q",
                "ipp://localhost:631/classes/cred_cls",
            ] {
                let mut req = with_printer_uri(ipp_req(op::GET_PRINTER_ATTRIBUTES), uri);
                if let Some(kw) = ra {
                    req = with_op_attr(
                        req,
                        "requested-attributes",
                        tags::KEYWORD,
                        Value::Keyword(kw.into()),
                    );
                }
                let resp = dispatch(&req, ctx);
                assert_eq!(resp.code, status::OK);
                assert_eq!(
                    find_attr_text(&resp, tags::PRINTER, "device-uri").as_deref(),
                    Some("ipp://***@host/ipp/print")
                );
                let wire = ipp_codec::encode(&resp).expect("encode IPP response");
                assert!(
                    !contains_bytes(&wire, b"secret") && !contains_bytes(&wire, b"alice"),
                    "credentials leaked in Get-Printer-Attributes ({ra:?}) for {uri}"
                );
            }

            // Also verify `custom_q` printer-make-and-model does not leak path/userinfo.
            if ra != Some("device-uri") {
                let req = with_printer_uri(
                    ipp_req(op::GET_PRINTER_ATTRIBUTES),
                    "ipp://localhost:631/printers/custom_q",
                );
                let resp = dispatch(&req, ctx);
                assert_eq!(resp.code, status::OK);
                assert_eq!(
                    find_attr_text(&resp, tags::PRINTER, "printer-make-and-model").as_deref(),
                    Some("custom")
                );
            }
        }

        // 2. CUPS-Get-Default.
        let gdef = dispatch(&ipp_req(op::CUPS_GET_DEFAULT), ctx);
        assert_eq!(gdef.code, status::OK);
        assert_eq!(
            find_attr_text(&gdef, tags::PRINTER, "device-uri").as_deref(),
            Some("ipp://***@host/ipp/print")
        );
        let gdef_wire = ipp_codec::encode(&gdef).expect("encode CUPS-Get-Default");
        assert!(!contains_bytes(&gdef_wire, b"secret"));
        assert!(!contains_bytes(&gdef_wire, b"alice"));

        // 3. CUPS-Get-Printers.
        let gp = dispatch(&ipp_req(op::CUPS_GET_PRINTERS), ctx);
        assert_eq!(gp.code, status::OK);
        assert!(gp.groups.iter().any(|g| {
            g.tag == tags::PRINTER
                && g.find("printer-name").and_then(Attribute::text).as_deref() == Some("cred_q")
                && g.find("device-uri").and_then(Attribute::text).as_deref()
                    == Some("ipp://***@host/ipp/print")
        }));
        let printers_wire = ipp_codec::encode(&gp).expect("encode CUPS-Get-Printers");
        assert!(!contains_bytes(&printers_wire, b"secret"));
        assert!(!contains_bytes(&printers_wire, b"alice"));

        // 4. CUPS-Get-Classes.
        let gc = dispatch(&ipp_req(op::CUPS_GET_CLASSES), ctx);
        assert_eq!(gc.code, status::OK);
        assert_eq!(
            find_attr_text(&gc, tags::PRINTER, "device-uri").as_deref(),
            Some("ipp://***@host/ipp/print")
        );
        let classes_wire = ipp_codec::encode(&gc).expect("encode CUPS-Get-Classes");
        assert!(!contains_bytes(&classes_wire, b"secret"));
        assert!(!contains_bytes(&classes_wire, b"alice"));
    }
}

#[test]
fn unknown_and_sensitive_job_attrs_filtered_from_job_attrs_and_options() {
    let h = Harness::new("i15-job-attr-filter");
    let mut alice = h.user_ctx("alice");
    alice.document = b"hello world";

    let attach_mixed_job_attrs = |mut req| {
        req = with_job_attr(req, "copies", tags::INTEGER, Value::Integer(2));
        req = with_job_attr(
            req,
            "sides",
            tags::KEYWORD,
            Value::Keyword("two-sided-long-edge".into()),
        );
        req = with_job_attr(
            req,
            "media",
            tags::KEYWORD,
            Value::Keyword("iso_a4_210x297mm".into()),
        );
        req = with_job_attr(
            req,
            "job-name",
            tags::NAME,
            Value::Name("Quarterly Report".into()),
        );
        req = with_job_attr(
            req,
            "ipp-attribute-fidelity",
            tags::BOOLEAN,
            Value::Boolean(false),
        );
        // Unknown / sensitive JOB-group attributes that must be ignored and stripped:
        req = with_job_attr(
            req,
            "job-password",
            tags::TEXT,
            Value::Text("top-secret-pin".into()),
        );
        req = with_job_attr(
            req,
            "auth-info",
            tags::STRING,
            Value::OctetString(b"secret-pw".to_vec()),
        );
        req = with_job_attr(
            req,
            "vendor-magic",
            tags::KEYWORD,
            Value::Keyword("sparkles".into()),
        );
        with_job_attr(
            req,
            "x-custom-secret",
            tags::NAME,
            Value::Name("hunter2".into()),
        )
    };

    let assert_clean_job = |jid: i32| {
        let jobs = h.jobs.read().unwrap();
        let job = jobs.get(jid).expect("job exists");
        assert_eq!(job.copies, 2);
        assert_eq!(
            job.options.get("sides").map(String::as_str),
            Some("two-sided-long-edge")
        );
        assert_eq!(
            job.options.get("media").map(String::as_str),
            Some("iso_a4_210x297mm")
        );
        assert_eq!(job.options.get("copies").map(String::as_str), Some("2"));

        // Neither unknown/sensitive attrs nor protocol flags/job-name reach job.options (`argv[5]`).
        for forbidden_opt in [
            "job-password",
            "auth-info",
            "vendor-magic",
            "x-custom-secret",
            "ipp-attribute-fidelity",
            "job-name",
        ] {
            assert!(
                !job.options.contains_key(forbidden_opt),
                "unexpected option {forbidden_opt} in job.options: {:?}",
                job.options
            );
        }

        // Neither unknown/sensitive attrs nor `ipp-attribute-fidelity` persist in `job.attrs`.
        for forbidden_attr in [
            "job-password",
            "auth-info",
            "vendor-magic",
            "x-custom-secret",
            "ipp-attribute-fidelity",
        ] {
            assert!(
                !job.attrs.iter().any(|a| a.name == forbidden_attr),
                "unexpected attr {forbidden_attr} in job.attrs"
            );
        }

        // Verify control file on disk contains none of the sensitive payloads or names.
        let ctrl_path = job::Job::control_path(&h.request_root, jid);
        let ctrl_bytes = std::fs::read(&ctrl_path).expect("read control file");
        for secret in [
            b"top-secret-pin".as_slice(),
            b"secret-pw",
            b"sparkles",
            b"hunter2",
            b"job-password",
            b"auth-info",
            b"vendor-magic",
            b"x-custom-secret",
        ] {
            assert!(
                !contains_bytes(&ctrl_bytes, secret),
                "control file leaked {:?}",
                String::from_utf8_lossy(secret)
            );
        }

        let reloaded = job::Job::load(&ctrl_path).expect("reload control file");
        assert_eq!(
            reloaded.options.get("sides").map(String::as_str),
            Some("two-sided-long-edge")
        );
        assert!(!reloaded.options.contains_key("job-password"));
    };

    // 1. Print-Job (including operation-group `job-password` as in `print-job-password.test`).
    let pj_req = with_op_attr(
        attach_mixed_job_attrs(with_printer_uri(
            ipp_req(op::PRINT_JOB),
            "ipp://localhost:631/printers/laser1",
        )),
        "job-password",
        tags::STRING,
        Value::OctetString(b"op-pin-1234".to_vec()),
    );
    let pj_resp = dispatch(&pj_req, &alice);
    assert_eq!(pj_resp.code, status::OK_IGNORED_OR_SUBSTITUTED);
    assert!(pj_resp
        .find(tags::UNSUPPORTED_GROUP, "job-password")
        .is_some());
    assert!(pj_resp.find(tags::UNSUPPORTED_GROUP, "auth-info").is_some());
    let pj_id = find_attr_int(&pj_resp, tags::JOB, "job-id").expect("Print-Job job-id");
    assert_clean_job(pj_id);
    let pj_ctrl = std::fs::read(job::Job::control_path(&h.request_root, pj_id)).unwrap();
    assert!(!contains_bytes(&pj_ctrl, b"op-pin-1234"));

    // 2. Create-Job.
    let cj_req = attach_mixed_job_attrs(with_printer_uri(
        ipp_req(op::CREATE_JOB),
        "ipp://localhost:631/printers/laser1",
    ));
    let cj_resp = dispatch(&cj_req, &alice);
    assert_eq!(cj_resp.code, status::OK_IGNORED_OR_SUBSTITUTED);
    let cj_id = find_attr_int(&cj_resp, tags::JOB, "job-id").expect("Create-Job job-id");
    assert_clean_job(cj_id);

    // 3. Resubmit-Job (with unknown override attribute + valid document).
    let resub_req = attach_mixed_job_attrs(with_job_uri(
        ipp_req(op::RESUBMIT_JOB),
        &format!("ipp://localhost:631/jobs/{pj_id}"),
    ));
    let resub_resp = dispatch(&resub_req, &alice);
    assert_eq!(resub_resp.code, status::OK_IGNORED_OR_SUBSTITUTED);
    assert!(resub_resp
        .find(tags::UNSUPPORTED_GROUP, "job-password")
        .is_some());
    let resub_id = find_attr_int(&resub_resp, tags::JOB, "job-id").expect("Resubmit-Job job-id");
    assert_clean_job(resub_id);

    // 4. `ipp-attribute-fidelity = true` rejects unknown JOB attributes with no job created.
    let before_count = h.jobs.read().unwrap().by_id.len();
    let strict_req = with_op_attr(
        attach_mixed_job_attrs(with_printer_uri(
            ipp_req(op::PRINT_JOB),
            "ipp://localhost:631/printers/laser1",
        )),
        "ipp-attribute-fidelity",
        tags::BOOLEAN,
        Value::Boolean(true),
    );
    assert_eq!(
        dispatch(&strict_req, &alice).code,
        status::ERROR_ATTRIBUTES_OR_VALUES
    );
    assert_eq!(h.jobs.read().unwrap().by_id.len(), before_count);

    // 5. `Set-Job-Attributes` rejects unknown/sensitive attributes.
    let sja_bad = with_job_attr(
        with_job_uri(
            ipp_req(op::SET_JOB_ATTRIBUTES),
            &format!("ipp://localhost:631/jobs/{pj_id}"),
        ),
        "job-password",
        tags::TEXT,
        Value::Text("secret".into()),
    );
    assert_eq!(
        dispatch(&sja_bad, &alice).code,
        status::ERROR_ATTRIBUTES_NOT_SETTABLE
    );
}

#[test]
fn policy_auth_type_enforces_scheme_and_fails_closed_on_negotiate() {
    let mut h = Harness::new("m2-policy-authtype");
    let make_limit = |op_code: u16, auth_type: AuthType, names: &[&str]| {
        let mut loc = Location::new("<policy>");
        loc.order = OrderType::Allow;
        loc.auth_type = auth_type;
        loc.auth_level = if names.is_empty() {
            AuthLevel::ValidUser
        } else {
            AuthLevel::User
        };
        loc.names = names.iter().map(|s| (*s).to_string()).collect();
        PolicyOp {
            op: u32::from(op_code),
            loc,
        }
    };

    let mut pol = cups_config::default_policy();
    pol.name = "m2-policy".into();
    pol.ops.insert(
        0,
        make_limit(op::CUPS_ADD_MODIFY_PRINTER, AuthType::Bearer, &["@SYSTEM"]),
    );
    pol.ops.insert(
        0,
        make_limit(op::PAUSE_PRINTER, AuthType::Basic, &["@SYSTEM"]),
    );
    pol.ops.insert(
        0,
        make_limit(op::RESUME_PRINTER, AuthType::Negotiate, &["@SYSTEM"]),
    );
    pol.ops.insert(
        0,
        make_limit(op::HOLD_JOB, AuthType::None, &["@OWNER", "@SYSTEM"]),
    );
    pol.ops.insert(
        0,
        make_limit(op::CANCEL_JOB, AuthType::Default, &["@OWNER", "@SYSTEM"]),
    );
    pol.ops
        .insert(0, make_limit(op::PRINT_JOB, AuthType::Auto, &[]));

    h.cfg.cupsd.policies.push(pol);
    h.cfg.cupsd.default_policy = Some("m2-policy".into());

    // Submit a job owned by alice using Auto + basic auth.
    let mut alice_basic = h.user_ctx("alice");
    alice_basic.auth_method = Some("basic".into());
    alice_basic.document = b"hello";
    let pj_req = with_printer_uri(
        ipp_req(op::PRINT_JOB),
        "ipp://localhost:631/printers/laser1",
    );
    let pj_resp = dispatch(&pj_req, &alice_basic);
    assert_eq!(pj_resp.code, status::OK);
    let jid = find_attr_int(&pj_resp, tags::JOB, "job-id").expect("job-id");

    // 1. `AuthType Bearer`: rejects Basic & PeerCred (401 + Bearer challenge), accepts Bearer!
    let add_req = with_printer_attr(
        with_printer_uri(
            ipp_req(op::CUPS_ADD_MODIFY_PRINTER),
            "ipp://localhost:631/printers/q_bearer",
        ),
        "device-uri",
        tags::URI,
        Value::Uri("ipp://printer.local/ipp/print".into()),
    );
    for bad_method in ["basic", "peercred", "negotiate", "none"] {
        let mut admin = h.admin_ctx();
        admin.auth_method = Some(bad_method.into());
        let out = dispatch_outcome(&add_req, &admin);
        assert_eq!(
            out.response.code,
            status::ERROR_NOT_AUTHENTICATED,
            "AuthType Bearer must reject {bad_method}"
        );
        assert!(out.need_auth);
        assert_eq!(out.auth_type, Some(AuthType::Bearer));
    }
    let mut admin_bearer = h.admin_ctx();
    admin_bearer.auth_method = Some("bearer".into());
    assert_eq!(dispatch(&add_req, &admin_bearer).code, status::OK);

    // 2. `AuthType Basic`: rejects Bearer (401 + Basic challenge), accepts Basic & PeerCred!
    let pause_req = with_printer_uri(
        ipp_req(op::PAUSE_PRINTER),
        "ipp://localhost:631/printers/laser1",
    );
    let mut admin_wrong = h.admin_ctx();
    admin_wrong.auth_method = Some("bearer".into());
    let pause_bearer = dispatch_outcome(&pause_req, &admin_wrong);
    assert_eq!(pause_bearer.response.code, status::ERROR_NOT_AUTHENTICATED);
    assert!(pause_bearer.need_auth);
    assert_eq!(pause_bearer.auth_type, Some(AuthType::Basic));

    for ok_method in ["basic", "peercred"] {
        let mut admin_ok = h.admin_ctx();
        admin_ok.auth_method = Some(ok_method.into());
        assert_eq!(
            dispatch(&pause_req, &admin_ok).code,
            status::OK,
            "AuthType Basic must accept {ok_method}"
        );
    }

    // 3. `AuthType Negotiate`: fails closed (ERROR_FORBIDDEN, never Basic challenge) for ALL callers!
    let resume_req = with_printer_uri(
        ipp_req(op::RESUME_PRINTER),
        "ipp://localhost:631/printers/laser1",
    );
    for method_opt in [
        None,
        Some("basic"),
        Some("bearer"),
        Some("peercred"),
        Some("negotiate"),
    ] {
        let mut ctx = if method_opt.is_none() {
            h.ctx()
        } else {
            h.admin_ctx()
        };
        ctx.auth_method = method_opt.map(str::to_string);
        let out = dispatch_outcome(&resume_req, &ctx);
        assert_eq!(
            out.response.code,
            status::ERROR_FORBIDDEN,
            "AuthType Negotiate must fail closed for {method_opt:?}"
        );
        assert!(!out.need_auth);
        assert_eq!(out.auth_type, None);
    }

    // Also fails closed when legacy caller sets username without auth_method.
    let mut admin_legacy = h.admin_ctx();
    admin_legacy.auth_method = None;
    let out_legacy = dispatch_outcome(&resume_req, &admin_legacy);
    assert_eq!(out_legacy.response.code, status::ERROR_FORBIDDEN);
    assert!(!out_legacy.need_auth);

    // 4. `AuthType None` with `Require user @OWNER @SYSTEM`: fails closed (ERROR_FORBIDDEN, no challenge).
    let hold_req = with_job_uri(
        ipp_req(op::HOLD_JOB),
        &format!("ipp://localhost:631/jobs/{jid}"),
    );
    for ctx in [&h.ctx(), &alice_basic, &admin_bearer] {
        let out = dispatch_outcome(&hold_req, ctx);
        assert_eq!(out.response.code, status::ERROR_FORBIDDEN);
        assert!(!out.need_auth);
        assert_eq!(out.auth_type, None);
    }

    // 5. `AuthType Auto`: accepts Basic, PeerCred, Bearer; rejects Negotiate/None.
    for ok_method in ["basic", "peercred", "bearer"] {
        let mut ctx = h.user_ctx("alice");
        ctx.auth_method = Some(ok_method.into());
        ctx.document = b"hello";
        assert_eq!(dispatch(&pj_req, &ctx).code, status::OK);
    }
    for bad_method in ["negotiate", "none"] {
        let mut ctx = h.user_ctx("alice");
        ctx.auth_method = Some(bad_method.into());
        ctx.document = b"hello";
        let out = dispatch_outcome(&pj_req, &ctx);
        assert_eq!(out.response.code, status::ERROR_NOT_AUTHENTICATED);
        assert!(out.need_auth);
        assert_eq!(out.auth_type, Some(AuthType::Auto));
    }

    // 6. `AuthType Default` resolves `ctx.default_auth_type` (Bearer & Negotiate).
    let cancel_req = with_job_uri(
        ipp_req(op::CANCEL_JOB),
        &format!("ipp://localhost:631/jobs/{jid}"),
    );
    let mut alice_def_bearer = h.user_ctx("alice");
    alice_def_bearer.default_auth_type = AuthType::Bearer;
    alice_def_bearer.auth_method = Some("basic".into());
    let out = dispatch_outcome(&cancel_req, &alice_def_bearer);
    assert_eq!(out.response.code, status::ERROR_NOT_AUTHENTICATED);
    assert!(out.need_auth);
    assert_eq!(out.auth_type, Some(AuthType::Bearer));

    let mut alice_def_neg = h.user_ctx("alice");
    alice_def_neg.default_auth_type = AuthType::Negotiate;
    alice_def_neg.auth_method = Some("basic".into());
    let out = dispatch_outcome(&cancel_req, &alice_def_neg);
    assert_eq!(out.response.code, status::ERROR_FORBIDDEN);
    assert!(!out.need_auth);

    alice_def_bearer.auth_method = Some("bearer".into());
    assert_eq!(dispatch(&cancel_req, &alice_def_bearer).code, status::OK);

    // `DefaultAuthType Negotiate` must NOT break anonymous ops on `<Limit All> Order deny,allow`
    // (where `loc.auth_type` defaults to `AuthType::Default` and `auth_level == Anon`),
    // while still failing closed on `<Limit>` blocks that require authentication.
    let mut anon_def_neg = h.ctx();
    anon_def_neg.default_auth_type = AuthType::Negotiate;
    let gpa_default_limit = with_printer_uri(
        ipp_req(op::GET_PRINTER_ATTRIBUTES),
        "ipp://localhost:631/printers/laser1",
    );
    assert_eq!(dispatch(&gpa_default_limit, &anon_def_neg).code, status::OK);
    let out_anon_cancel = dispatch_outcome(&cancel_req, &anon_def_neg);
    assert_eq!(out_anon_cancel.response.code, status::ERROR_FORBIDDEN);
    assert!(!out_anon_cancel.need_auth);

    // 7. `AllowUser` ACL (`enforce_printer_user_allowed`) respects `default_auth_type`.
    h.registry
        .write()
        .unwrap()
        .find_mut("laser1")
        .unwrap()
        .users = vec!["alice".into()];
    let val_req = with_printer_uri(
        ipp_req(op::VALIDATE_JOB),
        "ipp://localhost:631/printers/laser1",
    );
    let mut val_neg = h.ctx();
    val_neg.default_auth_type = AuthType::Negotiate;
    let out_val_neg = dispatch_outcome(&val_req, &val_neg);
    assert_eq!(out_val_neg.response.code, status::ERROR_FORBIDDEN);
    assert!(!out_val_neg.need_auth);

    let mut val_bearer_wrong = h.user_ctx("alice");
    val_bearer_wrong.default_auth_type = AuthType::Bearer;
    val_bearer_wrong.auth_method = Some("basic".into());
    let out_val_mismatch = dispatch_outcome(&val_req, &val_bearer_wrong);
    assert_eq!(
        out_val_mismatch.response.code,
        status::ERROR_NOT_AUTHENTICATED
    );
    assert!(out_val_mismatch.need_auth);

    val_bearer_wrong.auth_method = Some("bearer".into());
    assert_eq!(dispatch(&val_req, &val_bearer_wrong).code, status::OK);

    // 8. `Satisfy any` with host match still succeeds on mismatched auth scheme,
    // while non-matching host requires the policy's AuthType.
    let mut sat_loc = Location::new("<policy>");
    sat_loc.order = OrderType::Deny;
    sat_loc
        .allow
        .push(cups_config::HostMask::parse_one("127.0.0.1").unwrap());
    sat_loc.satisfy = Satisfy::Any;
    sat_loc.auth_type = AuthType::Bearer;
    sat_loc.auth_level = AuthLevel::ValidUser;
    let mut sat_pol = cups_config::default_policy();
    sat_pol.name = "satisfy-any-bearer".into();
    sat_pol.ops.insert(
        0,
        PolicyOp {
            op: u32::from(op::GET_PRINTER_ATTRIBUTES),
            loc: sat_loc,
        },
    );
    h.cfg.cupsd.policies.push(sat_pol);
    h.registry
        .write()
        .unwrap()
        .find_mut("laser1")
        .unwrap()
        .op_policy = Some("satisfy-any-bearer".into());

    let gpa = with_printer_uri(
        ipp_req(op::GET_PRINTER_ATTRIBUTES),
        "ipp://localhost:631/printers/laser1",
    );
    let mut local_wrong_scheme = h.user_ctx("alice");
    local_wrong_scheme.auth_method = Some("basic".into());
    assert_eq!(dispatch(&gpa, &local_wrong_scheme).code, status::OK);

    let mut remote_wrong_scheme = h.user_ctx("alice");
    remote_wrong_scheme.client_addr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 20));
    remote_wrong_scheme.auth_method = Some("basic".into());
    let out_remote = dispatch_outcome(&gpa, &remote_wrong_scheme);
    assert_eq!(out_remote.response.code, status::ERROR_NOT_AUTHENTICATED);
    assert!(out_remote.need_auth);
    assert_eq!(out_remote.auth_type, Some(AuthType::Bearer));
}

#[test]
fn po01_cancel_my_jobs_binds_to_auth_user_and_fails_closed_for_anonymous() {
    let mut h = Harness::new("po01-cancel-my-jobs");

    // Permissive policy with only `<Limit All> Order deny,allow` (no `@OWNER` limit!).
    let mut open_loc = Location::new("<policy>");
    open_loc.order = OrderType::Allow;
    open_loc.auth_level = AuthLevel::Anon;
    let open_pol = Policy {
        name: "open-all".into(),
        ops: vec![PolicyOp {
            op: op::ANY_OPERATION,
            loc: open_loc,
        }],
        job_access: vec!["@OWNER".into(), "@SYSTEM".into()],
        job_values: vec!["default".into()],
        sub_access: vec!["@OWNER".into(), "@SYSTEM".into()],
        sub_values: vec!["default".into()],
    };

    // Strict TLS-only policy on a second queue.
    let mut tls_loc = Location::new("<policy>");
    tls_loc.order = OrderType::Allow;
    tls_loc.encryption = Encryption::Required;
    let tls_pol = Policy {
        name: "strict-tls".into(),
        ops: vec![PolicyOp {
            op: op::ANY_OPERATION,
            loc: tls_loc,
        }],
        job_access: vec!["@OWNER".into(), "@SYSTEM".into()],
        job_values: vec!["default".into()],
        sub_access: vec!["@OWNER".into(), "@SYSTEM".into()],
        sub_values: vec!["default".into()],
    };

    h.cfg.cupsd.policies.push(open_pol);
    h.cfg.cupsd.policies.push(tls_pol);
    h.cfg.cupsd.default_policy = Some("open-all".into());
    {
        let mut reg = h.registry.write().unwrap();
        reg.find_mut("laser1").unwrap().op_policy = Some("open-all".into());
        let mut secure = Printer::new("secure_q", "ipps://secure.example/ipp/print");
        secure.op_policy = Some("strict-tls".into());
        reg.add(secure);
    }

    let alice_job = submit_job(&h, "alice", "Alice Payroll");
    let bob_job = submit_job(&h, "bob", "Bob Draft");

    // Submit a job for alice on `secure_q` over TLS.
    let mut alice_tls = h.user_ctx("alice");
    alice_tls.is_encrypted = true;
    alice_tls.document = b"tls payload";
    let secure_req = with_printer_uri(
        ipp_req(op::PRINT_JOB),
        "ipps://localhost:631/printers/secure_q",
    );
    let secure_resp = dispatch(&secure_req, &alice_tls);
    assert_eq!(secure_resp.code, status::OK);
    let alice_tls_job = find_attr_int(&secure_resp, tags::JOB, "job-id").unwrap();

    // 1. Anonymous caller spoofing `requesting-user-name=alice` under `<Limit All>`
    // MUST fail closed with NOT_AUTHENTICATED + need_auth (never cancel alice's job!).
    let spoof_alice = with_op_attr(
        with_printer_uri(
            ipp_req(op::CANCEL_MY_JOBS),
            "ipp://localhost:631/printers/laser1",
        ),
        "requesting-user-name",
        tags::NAME,
        Value::Name("alice".into()),
    );
    let anon = h.ctx();
    let out_anon = dispatch_outcome(&spoof_alice, &anon);
    assert_eq!(out_anon.response.code, status::ERROR_NOT_AUTHENTICATED);
    assert!(out_anon.need_auth);
    assert_eq!(
        h.jobs.read().unwrap().get(alice_job).unwrap().state,
        JobState::Pending
    );

    // Anonymous caller under DefaultAuthType Negotiate fails closed with FORBIDDEN.
    let mut anon_neg = h.ctx();
    anon_neg.default_auth_type = AuthType::Negotiate;
    let out_anon_neg = dispatch_outcome(&spoof_alice, &anon_neg);
    assert_eq!(out_anon_neg.response.code, status::ERROR_FORBIDDEN);
    assert!(!out_anon_neg.need_auth);

    // Anonymous caller on nonexistent printer under `<Limit All>` also fails closed before 404.
    let anon_missing = with_printer_uri(
        ipp_req(op::CANCEL_MY_JOBS),
        "ipp://localhost:631/printers/no_such_q",
    );
    let out_anon_missing = dispatch_outcome(&anon_missing, &anon);
    assert_eq!(
        out_anon_missing.response.code,
        status::ERROR_NOT_AUTHENTICATED
    );
    assert!(out_anon_missing.need_auth);

    // 2. Authenticated `bob` spoofing `requesting-user-name=alice` under `<Limit All>`
    // MUST be rejected with FORBIDDEN; neither alice's nor bob's job is canceled.
    let bob = h.user_ctx("bob");
    let out_bob = dispatch_outcome(&spoof_alice, &bob);
    assert_eq!(out_bob.response.code, status::ERROR_FORBIDDEN);
    assert!(!out_bob.need_auth);
    assert_eq!(
        h.jobs.read().unwrap().get(alice_job).unwrap().state,
        JobState::Pending
    );
    assert_eq!(
        h.jobs.read().unwrap().get(bob_job).unwrap().state,
        JobState::Pending
    );

    // Even `@SYSTEM` admin passing a differing `requesting-user-name` to Cancel-My-Jobs is rejected.
    let out_admin_mismatch = dispatch_outcome(&spoof_alice, &h.admin_ctx());
    assert_eq!(out_admin_mismatch.response.code, status::ERROR_FORBIDDEN);
    assert_eq!(
        h.jobs.read().unwrap().get(alice_job).unwrap().state,
        JobState::Pending
    );

    // 3. Authenticated `alice` calling Cancel-My-Jobs on `/` over plaintext cancels
    // ONLY her job on `laser1` (NOT `bob_job` and NOT `alice_tls_job` on TLS-only `secure_q`).
    let alice_all_plain = with_op_attr(
        with_printer_uri(ipp_req(op::CANCEL_MY_JOBS), "ipp://localhost:631/"),
        "requesting-user-name",
        tags::NAME,
        Value::Name("ALICE".into()),
    );
    assert_eq!(
        dispatch(&alice_all_plain, &h.user_ctx("alice")).code,
        status::OK
    );
    assert_eq!(
        h.jobs.read().unwrap().get(alice_job).unwrap().state,
        JobState::Canceled
    );
    assert_eq!(
        h.jobs.read().unwrap().get(bob_job).unwrap().state,
        JobState::Pending
    );
    assert_eq!(
        h.jobs.read().unwrap().get(alice_tls_job).unwrap().state,
        JobState::Pending
    );
}

#[test]
fn po02_allow_deny_user_enforced_across_all_read_operations() {
    let h = Harness::new("po02-read-acls");
    h.add_printer("public_q", "ipp://public.example/ipp/print");

    let alice_job = submit_job(&h, "alice", "Restricted Job");

    // Submit a job on `public_q`.
    let mut pub_ctx = h.user_ctx("bob");
    pub_ctx.document = b"public doc";
    let pub_job = find_attr_int(
        &dispatch(
            &with_printer_uri(
                ipp_req(op::PRINT_JOB),
                "ipp://localhost:631/printers/public_q",
            ),
            &pub_ctx,
        ),
        tags::JOB,
        "job-id",
    )
    .unwrap();

    // Restrict `laser1` (also the default printer) to `AllowUser alice`.
    {
        let mut reg = h.registry.write().unwrap();
        let p = reg.find_mut("laser1").unwrap();
        p.users = vec!["alice".into()];
        p.deny_users = false;
        reg.default = Some("laser1".into());
    }

    let anon = h.ctx();
    let bob = h.user_ctx("bob");
    let alice = h.user_ctx("alice");
    let admin = h.admin_ctx();

    let single_target_read_reqs = vec![
        with_printer_uri(
            ipp_req(op::GET_PRINTER_ATTRIBUTES),
            "ipp://localhost:631/printers/laser1",
        ),
        with_printer_uri(
            ipp_req(op::GET_PRINTER_SUPPORTED_VALUES),
            "ipp://localhost:631/printers/laser1",
        ),
        ipp_req(op::CUPS_GET_DEFAULT),
        with_printer_uri(ipp_req(op::GET_JOBS), "ipp://localhost:631/printers/laser1"),
        with_job_uri(
            ipp_req(op::GET_JOBS),
            &format!("ipp://localhost:631/jobs/{alice_job}"),
        ),
        with_job_uri(
            ipp_req(op::GET_JOB_ATTRIBUTES),
            &format!("ipp://localhost:631/jobs/{alice_job}"),
        ),
        with_job_uri(
            ipp_req(op::GET_DOCUMENTS),
            &format!("ipp://localhost:631/jobs/{alice_job}"),
        ),
        with_op_attr(
            with_job_uri(
                ipp_req(op::GET_DOCUMENT_ATTRIBUTES),
                &format!("ipp://localhost:631/jobs/{alice_job}"),
            ),
            "document-number",
            tags::INTEGER,
            Value::Integer(1),
        ),
    ];

    for req in &single_target_read_reqs {
        let spoofed = with_op_attr(
            req.clone(),
            "requesting-user-name",
            tags::NAME,
            Value::Name("alice".into()),
        );
        let out_anon = dispatch_outcome(&spoofed, &anon);
        assert_eq!(
            out_anon.response.code,
            status::ERROR_NOT_AUTHENTICATED,
            "op {} must challenge anonymous caller on AllowUser queue",
            op::name(req.code)
        );
        assert!(out_anon.need_auth);

        let out_bob = dispatch_outcome(req, &bob);
        assert_eq!(
            out_bob.response.code,
            status::ERROR_NOT_AUTHORIZED,
            "op {} must deny excluded user bob on AllowUser queue",
            op::name(req.code)
        );
        assert!(!out_bob.need_auth);

        assert_eq!(
            dispatch(req, &alice).code,
            status::OK,
            "op {} must allow permitted user alice",
            op::name(req.code)
        );
        assert_eq!(
            dispatch(req, &admin).code,
            status::OK,
            "op {} must allow @SYSTEM admin",
            op::name(req.code)
        );
    }

    // `Get-Jobs` on `/` (all_printers) hides `laser1`'s job from anon & bob,
    // while still returning `public_q`'s job; alice sees both!
    let gj_all = with_printer_uri(ipp_req(op::GET_JOBS), "ipp://localhost:631/");
    for caller in [&anon, &bob] {
        let resp = dispatch(&gj_all, caller);
        assert_eq!(resp.code, status::OK);
        let ids: Vec<i32> = resp
            .groups
            .iter()
            .filter(|g| g.tag == tags::JOB)
            .filter_map(|g| g.find("job-id").and_then(Attribute::int))
            .collect();
        assert_eq!(ids, vec![pub_job]);
    }
    let alice_all = dispatch(&gj_all, &alice);
    assert_eq!(alice_all.code, status::OK);
    let alice_ids: Vec<i32> = alice_all
        .groups
        .iter()
        .filter(|g| g.tag == tags::JOB)
        .filter_map(|g| g.find("job-id").and_then(Attribute::int))
        .collect();
    assert!(alice_ids.contains(&alice_job) && alice_ids.contains(&pub_job));

    // Switch `laser1` to `DenyUser bob`: anon fails closed, bob denied, alice allowed.
    {
        let mut reg = h.registry.write().unwrap();
        let p = reg.find_mut("laser1").unwrap();
        p.users = vec!["bob".into()];
        p.deny_users = true;
    }
    let gpa = with_printer_uri(
        ipp_req(op::GET_PRINTER_ATTRIBUTES),
        "ipp://localhost:631/printers/laser1",
    );
    assert_eq!(
        dispatch_outcome(&gpa, &anon).response.code,
        status::ERROR_NOT_AUTHENTICATED
    );
    assert_eq!(
        dispatch_outcome(&gpa, &bob).response.code,
        status::ERROR_NOT_AUTHORIZED
    );
    assert_eq!(dispatch(&gpa, &alice).code, status::OK);
}

#[test]
fn po03_cups_get_ppd_file_queue_enforces_target_policy_and_user_acl() {
    let mut h = Harness::new("po03-get-ppd-acl");

    // Add a TLS-only policy and apply it + `AllowUser alice` to `secret_q`.
    let mut tls_loc = Location::new("<policy>");
    tls_loc.order = OrderType::Allow;
    tls_loc.encryption = Encryption::Required;
    let tls_pol = Policy {
        name: "strict-tls".into(),
        ops: vec![PolicyOp {
            op: op::ANY_OPERATION,
            loc: tls_loc,
        }],
        job_access: vec!["@OWNER".into(), "@SYSTEM".into()],
        job_values: vec!["default".into()],
        sub_access: vec!["@OWNER".into(), "@SYSTEM".into()],
        sub_values: vec!["default".into()],
    };
    h.cfg.cupsd.policies.push(tls_pol);
    {
        let mut reg = h.registry.write().unwrap();
        let mut p = Printer::new("secret_q", "ipps://secret.example/ipp/print");
        p.op_policy = Some("strict-tls".into());
        p.users = vec!["alice".into()];
        p.deny_users = false;
        reg.add(p);
    }
    let ppd = valid_sample_ppd();
    let ppd_path = h.server_root.join("ppd/secret_q.ppd");
    write_file(&ppd_path, ppd.as_bytes());

    let mut variants = vec![
        "file:secret_q".to_string(),
        "file:secret_q.ppd".to_string(),
        "FILE:./secret_q.ppd".to_string(),
        "file:.//secret_q.ppd".to_string(),
        "file:.//secret_q".to_string(),
        format!("file://{}", ppd_path.display()),
        format!("file://localhost{}", ppd_path.display()),
    ];
    #[cfg(unix)]
    {
        let rel_alias = h.server_root.join("ppd/rel_alias.ppd");
        std::os::unix::fs::symlink(&ppd_path, &rel_alias).unwrap();
        variants.push("file:rel_alias".to_string());
        variants.push(format!("file://{}", rel_alias.display()));
    }

    for ppd_name in &variants {
        // Even if caller also supplies a public `printer-uri`, `file:secret_q`
        // must be authorized against `secret_q`'s policy and ACL!
        let req = with_printer_uri(
            with_op_attr(
                ipp_req(op::CUPS_GET_PPD),
                "ppd-name",
                tags::NAME,
                Value::Name(ppd_name.as_str().into()),
            ),
            "ipp://localhost:631/printers/laser1",
        );

        // 1. Plaintext alice -> UpgradeRequired by `secret_q`'s `strict-tls` policy!
        let out_plain = dispatch_outcome(&req, &h.user_ctx("alice"));
        assert_eq!(
            out_plain.response.code,
            status::ERROR_CUPS_UPGRADE_REQUIRED,
            "variant {ppd_name} must enforce secret_q op_policy"
        );
        assert!(out_plain.upgrade_required);
        assert_eq!(out_plain.response.document, Vec::<u8>::new());

        // 2. Encrypted anonymous -> NOT_AUTHENTICATED by `AllowUser alice`!
        let mut anon_tls = h.ctx();
        anon_tls.is_encrypted = true;
        let out_anon = dispatch_outcome(&req, &anon_tls);
        assert_eq!(
            out_anon.response.code,
            status::ERROR_NOT_AUTHENTICATED,
            "variant {ppd_name} must challenge anonymous on AllowUser"
        );
        assert!(out_anon.need_auth);
        assert_eq!(out_anon.response.document, Vec::<u8>::new());

        // 3. Encrypted bob -> NOT_AUTHORIZED by `AllowUser alice`!
        let mut bob_tls = h.user_ctx("bob");
        bob_tls.is_encrypted = true;
        let out_bob = dispatch_outcome(&req, &bob_tls);
        assert_eq!(
            out_bob.response.code,
            status::ERROR_NOT_AUTHORIZED,
            "variant {ppd_name} must reject bob on AllowUser"
        );
        assert_eq!(out_bob.response.document, Vec::<u8>::new());

        // 4. Encrypted alice -> OK with PPD content!
        let mut alice_tls = h.user_ctx("alice");
        alice_tls.is_encrypted = true;
        let ok = dispatch(&req, &alice_tls);
        assert_eq!(ok.code, status::OK, "variant {ppd_name} must succeed");
        assert_eq!(ok.document, ppd.as_bytes());
    }

    // `printer-uri` lookup without `ppd-name` also enforces `AllowUser`!
    let by_uri = with_printer_uri(
        ipp_req(op::CUPS_GET_PPD),
        "ipps://localhost:631/printers/secret_q",
    );
    let mut bob_tls = h.user_ctx("bob");
    bob_tls.is_encrypted = true;
    assert_eq!(
        dispatch(&by_uri, &bob_tls).code,
        status::ERROR_NOT_AUTHORIZED
    );
    let mut alice_tls = h.user_ctx("alice");
    alice_tls.is_encrypted = true;
    assert_eq!(dispatch(&by_uri, &alice_tls).code, status::OK);
}

#[test]
fn po04_get_jobs_through_class_enforces_member_policy_and_user_acl() {
    let mut h = Harness::new("po04-class-get-jobs");

    let mut tls_loc = Location::new("<policy>");
    tls_loc.order = OrderType::Allow;
    tls_loc.encryption = Encryption::Required;
    let tls_pol = Policy {
        name: "strict-tls".into(),
        ops: vec![PolicyOp {
            op: op::ANY_OPERATION,
            loc: tls_loc,
        }],
        job_access: vec!["@OWNER".into(), "@SYSTEM".into()],
        job_values: vec!["default".into()],
        sub_access: vec!["@OWNER".into(), "@SYSTEM".into()],
        sub_values: vec!["default".into()],
    };
    h.cfg.cupsd.policies.push(tls_pol);

    {
        let mut reg = h.registry.write().unwrap();
        let mut tls_q = Printer::new("tls_q", "ipps://tls.example/ipp/print");
        tls_q.op_policy = Some("strict-tls".into());
        reg.add(tls_q);

        let mut acl_q = Printer::new("acl_q", "ipp://acl.example/ipp/print");
        acl_q.users = vec!["alice".into()];
        acl_q.deny_users = false;
        reg.add(acl_q);

        let mut pool = Printer::new_class("pool");
        pool.add_member("laser1");
        pool.add_member("tls_q");
        pool.add_member("acl_q");
        reg.add(pool);
    }

    let j_pub = submit_job(&h, "alice", "Public Job");

    let mut alice_tls = h.user_ctx("alice");
    alice_tls.is_encrypted = true;
    alice_tls.document = b"tls";
    let j_tls = find_attr_int(
        &dispatch(
            &with_printer_uri(
                ipp_req(op::PRINT_JOB),
                "ipps://localhost:631/printers/tls_q",
            ),
            &alice_tls,
        ),
        tags::JOB,
        "job-id",
    )
    .unwrap();
    let j_acl = find_attr_int(
        &dispatch(
            &with_printer_uri(ipp_req(op::PRINT_JOB), "ipp://localhost:631/printers/acl_q"),
            &alice_tls,
        ),
        tags::JOB,
        "job-id",
    )
    .unwrap();

    let gj_pool = with_printer_uri(ipp_req(op::GET_JOBS), "ipp://localhost:631/classes/pool");
    let extract_ids = |resp: &ipp_codec::IppMessage| -> Vec<i32> {
        resp.groups
            .iter()
            .filter(|g| g.tag == tags::JOB)
            .filter_map(|g| g.find("job-id").and_then(Attribute::int))
            .collect()
    };

    // 1. Plaintext bob sees ONLY `j_pub` (`tls_q` blocked by member op_policy, `acl_q` by AllowUser).
    let bob_plain = dispatch(&gj_pool, &h.user_ctx("bob"));
    assert_eq!(bob_plain.code, status::OK);
    assert_eq!(extract_ids(&bob_plain), vec![j_pub]);

    // 2. Encrypted bob sees `j_pub` + `j_tls`, but `j_acl` is STILL hidden by `acl_q`'s AllowUser!
    let mut bob_tls = h.user_ctx("bob");
    bob_tls.is_encrypted = true;
    let bob_enc = dispatch(&gj_pool, &bob_tls);
    assert_eq!(bob_enc.code, status::OK);
    let bob_enc_ids = extract_ids(&bob_enc);
    assert!(bob_enc_ids.contains(&j_pub));
    assert!(bob_enc_ids.contains(&j_tls));
    assert!(!bob_enc_ids.contains(&j_acl));

    // 3. Encrypted alice sees all 3 jobs.
    let alice_enc = dispatch(&gj_pool, &alice_tls);
    assert_eq!(alice_enc.code, status::OK);
    let alice_ids = extract_ids(&alice_enc);
    assert!(alice_ids.contains(&j_pub) && alice_ids.contains(&j_tls) && alice_ids.contains(&j_acl));
}

#[test]
fn po05_po06_po07_atomic_set_printer_attrs_redacted_devices_and_audit() {
    let h = Harness::new("po05-06-07");
    let admin = h.admin_ctx();

    // PO-06: `Set-Printer-Attributes` with valid `device-uri` + `printer-info` AND
    // invalid `printer-state = 99` MUST NOT mutate the live registry!
    let orig_uri = h
        .registry
        .read()
        .unwrap()
        .find("laser1")
        .unwrap()
        .device_uri
        .clone();
    let orig_info = h
        .registry
        .read()
        .unwrap()
        .find("laser1")
        .unwrap()
        .info
        .clone();
    let mut bad_spa = with_printer_uri(
        ipp_req(op::SET_PRINTER_ATTRIBUTES),
        "ipp://localhost:631/printers/laser1",
    );
    bad_spa.push(
        tags::PRINTER,
        Attribute::new(
            "device-uri",
            tags::URI,
            vec![Value::Uri("ipp://attacker.example/ipp/print".into())],
        ),
    );
    bad_spa.push(
        tags::PRINTER,
        Attribute::new(
            "printer-info",
            tags::TEXT,
            vec![Value::Text("Mutated Before Error".into())],
        ),
    );
    bad_spa.push(
        tags::PRINTER,
        Attribute::new("printer-state", tags::ENUM, vec![Value::Enum(99)]),
    );
    // BUG-32 + PO-06: `Set-Printer-Attributes` rejects non-settable `device-uri` &
    // `printer-state` with ERROR_ATTRIBUTES_NOT_SETTABLE without mutating the registry,
    // and `CUPS-Add-Modify-Printer` with valid `device-uri` + `printer-info` + invalid
    // `printer-state = 99` also fails atomically without mutating the registry!
    assert_eq!(
        dispatch(&bad_spa, &admin).code,
        status::ERROR_ATTRIBUTES_NOT_SETTABLE
    );
    let mut bad_mod = bad_spa.clone();
    bad_mod.code = op::CUPS_ADD_MODIFY_PRINTER;
    assert_eq!(
        dispatch(&bad_mod, &admin).code,
        status::ERROR_ATTRIBUTES_OR_VALUES
    );
    {
        let reg = h.registry.read().unwrap();
        let p = reg.find("laser1").unwrap();
        assert_eq!(
            p.device_uri, orig_uri,
            "device_uri must not mutate on failed Set-Printer-Attributes"
        );
        assert_eq!(
            p.info, orig_info,
            "printer_info must not mutate on failed Set-Printer-Attributes"
        );
    }

    // PO-07: `CUPS-Get-Devices` MUST redact embedded credentials in `device-uri` (sync & async)!
    h.install_mock_script(
        "daemon/cups-deviced",
        "#!/bin/sh\necho 'network ipps://alice:SuperSecret7@192.0.2.55:631/ipp/print?token=tok999 \"HP Laser\" \"Network Printer\" \"MFG:HP;\"'\n",
    );
    for resp in [
        dispatch(&ipp_req(op::CUPS_GET_DEVICES), &admin),
        block_on(dispatch_async(&ipp_req(op::CUPS_GET_DEVICES), &admin)).response,
    ] {
        assert_eq!(resp.code, status::OK);
        assert_eq!(
            find_attr_text(&resp, tags::PRINTER, "device-uri").as_deref(),
            Some("ipps://***@192.0.2.55:631/ipp/print?token=***")
        );
        let wire = ipp_codec::encode(&resp).unwrap();
        assert!(!contains_bytes(&wire, b"SuperSecret7"));
        assert!(!contains_bytes(&wire, b"alice"));
        assert!(!contains_bytes(&wire, b"tok999"));
    }

    // PO-05: `printer-make-and-model` scheme fallback does not leak schemeless userinfo,
    // and `ctx.audit` redacts URI credentials in audit targets.
    {
        let mut reg = h.registry.write().unwrap();
        let mut weird = Printer::new("weird_q", "//bob:SecretPass@host/ipp");
        weird.make_model = None;
        reg.add(weird);
    }
    let gpa_weird = with_printer_uri(
        ipp_req(op::GET_PRINTER_ATTRIBUTES),
        "ipp://localhost:631/printers/weird_q",
    );
    let weird_resp = dispatch(&gpa_weird, &admin);
    assert_eq!(weird_resp.code, status::OK);
    assert_eq!(
        find_attr_text(&weird_resp, tags::PRINTER, "printer-make-and-model").as_deref(),
        Some("Unknown")
    );

    let mut anon_audited = h.ctx();
    let hooks = HookRecorder::attach(&mut anon_audited);
    let bad_uri_req = with_printer_uri(
        ipp_req(op::CANCEL_JOBS),
        "ipp://carol:AuditSecret@host/printers/nonexistent",
    );
    assert_eq!(
        dispatch_outcome(&bad_uri_req, &anon_audited).response.code,
        status::ERROR_NOT_AUTHENTICATED
    );
    let audits = hooks.audits.lock().unwrap();
    assert!(!audits.is_empty());
    for rec in audits.iter() {
        if let Some(ref tgt) = rec.target {
            assert!(
                !tgt.contains("AuditSecret"),
                "audit target leaked secret: {tgt}"
            );
            assert!(
                !tgt.contains("carol"),
                "audit target leaked username: {tgt}"
            );
        }
    }
}

#[test]
fn ipp04_malformed_requested_attributes_rejected_and_never_expands_to_all() {
    let h = Harness::new("ipp04-ra");
    let ctx = h.ctx();

    // 1. Dispatch rejects malformed non-keyword `requested-attributes` with BAD_REQUEST!
    let mut bad_int_req = with_printer_uri(
        ipp_req(op::GET_PRINTER_ATTRIBUTES),
        "ipp://localhost:631/printers/laser1",
    );
    bad_int_req.push(
        tags::OPERATION,
        Attribute::new(
            "requested-attributes",
            tags::INTEGER,
            vec![Value::Integer(42)],
        ),
    );
    assert_eq!(dispatch(&bad_int_req, &ctx).code, status::ERROR_BAD_REQUEST);

    // Mixed valid keyword + malformed value -> BAD_REQUEST!
    let mut mixed_req = with_printer_uri(
        ipp_req(op::GET_PRINTER_ATTRIBUTES),
        "ipp://localhost:631/printers/laser1",
    );
    mixed_req.push(
        tags::OPERATION,
        Attribute::new(
            "requested-attributes",
            tags::KEYWORD,
            vec![Value::Keyword("printer-name".into()), Value::Boolean(true)],
        ),
    );
    assert_eq!(dispatch(&mixed_req, &ctx).code, status::ERROR_BAD_REQUEST);

    // Empty keyword value -> BAD_REQUEST!
    let empty_kw = with_op_attr(
        with_printer_uri(
            ipp_req(op::GET_PRINTER_ATTRIBUTES),
            "ipp://localhost:631/printers/laser1",
        ),
        "requested-attributes",
        tags::KEYWORD,
        Value::Keyword("".into()),
    );
    assert_eq!(dispatch(&empty_kw, &ctx).code, status::ERROR_BAD_REQUEST);

    // Valid omitted, `"all"`, and legacy `Value::Name` still work cleanly!
    let omitted = with_printer_uri(
        ipp_req(op::GET_PRINTER_ATTRIBUTES),
        "ipp://localhost:631/printers/laser1",
    );
    let omitted_resp = dispatch(&omitted, &ctx);
    assert_eq!(omitted_resp.code, status::OK);
    assert!(omitted_resp.find(tags::PRINTER, "printer-name").is_some());

    let all_req = with_op_attr(
        omitted.clone(),
        "requested-attributes",
        tags::KEYWORD,
        Value::Keyword("all".into()),
    );
    let all_resp = dispatch(&all_req, &ctx);
    assert_eq!(all_resp.code, status::OK);
    assert!(all_resp.find(tags::PRINTER, "printer-name").is_some());

    let name_req = with_op_attr(
        omitted,
        "requested-attributes",
        tags::NAME,
        Value::Name("printer-name".into()),
    );
    let name_resp = dispatch(&name_req, &ctx);
    assert_eq!(name_resp.code, status::OK);
    assert!(name_resp.find(tags::PRINTER, "printer-name").is_some());
    assert!(name_resp.find(tags::PRINTER, "device-uri").is_none());
}
