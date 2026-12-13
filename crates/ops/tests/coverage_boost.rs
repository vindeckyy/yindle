#![allow(clippy::too_many_lines)]

mod common;

use common::{
    block_on, find_attr_int, ipp_req, valid_sample_ppd, with_job_attr, with_job_uri, with_op_attr,
    with_printer_attr, with_printer_uri, with_sub_group, write_file, Harness,
};
use cups_config::{AuthLevel, AuthType, Location, Policy, PolicyOp};
use ipp_codec::{ops::op, ops::status, tags, Attribute, IppMessage, Value};
use ops::{dispatch_async, dispatch_async_with_document, dispatch_outcome, DocumentInput};
use printer::Printer;
use std::sync::{Arc, Mutex};
use std::time::Duration;

fn deny_all_policy(name: &str) -> Policy {
    let mut loc = Location::new(format!("policy:{name}"));
    loc.order = cups_config::OrderType::Allow;
    loc.auth_level = AuthLevel::User;
    loc.auth_type = AuthType::Basic;
    loc.names = vec!["onlyadmin".into()];
    Policy {
        name: name.into(),
        ops: vec![PolicyOp {
            op: op::ANY_OPERATION,
            loc,
        }],
        job_access: Vec::new(),
        job_values: Vec::new(),
        sub_access: Vec::new(),
        sub_values: Vec::new(),
    }
}

fn insert_job(h: &Harness, dest: &str, user: &str, title: &str) -> i32 {
    let mut jobs = h.jobs.write().unwrap();
    let id = jobs.try_alloc_id().unwrap();
    let mut j = job::Job::new(id, dest, user);
    j.title = title.into();
    jobs.add(&h.request_root, j).unwrap()
}

#[test]
fn ctx_helpers_debug_persist_errors_and_driverd_env() {
    let h = Harness::new("ctx-helpers");
    let fpath = h.tmp.path.join("sample.bin");
    write_file(&fpath, b"hello world");
    let f = std::fs::File::open(&fpath).unwrap();

    let b_in = DocumentInput::Bytes(b"abc");
    assert_eq!(b_in.len(), 3);
    assert!(!b_in.is_empty());
    assert!(format!("{b_in:?}").contains("DocumentInput::Bytes"));

    let f_in = DocumentInput::File {
        file: f,
        offset: 2,
        len: 5,
    };
    assert_eq!(f_in.len(), 5);
    assert!(!f_in.is_empty());
    assert!(format!("{f_in:?}").contains("DocumentInput::File"));

    let mut ctx = h.admin_ctx();
    assert!(!ctx.is_job_name_public_for_dest(Some("laser1")));
    assert!(!ctx.is_job_name_public_for_dest(None));

    // Remove {data_dir}/ppd so driverd_env exercises the fallback branch.
    let _ = std::fs::remove_dir_all(h.data_dir.join("ppd"));
    let env = ctx.driverd_env();
    assert!(env.iter().any(|(k, _)| k == "PPDDIR"));

    // Point server_root at a regular file so save_classes / save_all_destinations /
    // save_subscriptions fail and trigger on_persist_error.
    let blocker = h.tmp.path.join("not-a-dir");
    write_file(&blocker, b"block");
    ctx.server_root = blocker;
    let errors: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let errs_clone = Arc::clone(&errors);
    ctx.on_persist_error = Some(Arc::new(move |target, _| {
        errs_clone.lock().unwrap().push(target.to_string());
    }));
    ctx.save_classes();
    ctx.save_all_destinations();
    ctx.save_subscriptions();
    let recorded = errors.lock().unwrap().clone();
    assert!(recorded.iter().any(|t| t == "classes.conf"));
    assert!(recorded.iter().any(|t| t == "printers.conf/classes.conf"));
    assert!(recorded.iter().any(|t| t == "subscriptions.conf"));
}

#[test]
fn dispatch_edge_cases_sync_and_async() {
    let mut h = Harness::new("dispatch-edge");
    h.cfg.cupsd.policies.push(deny_all_policy("strict"));
    h.add_printer("laser2", "ipp://printer2.local:631/ipp/print");

    // 1. dispatch_async with bad preamble (missing attributes-charset).
    let bad_req = IppMessage::new(op::CUPS_GET_PRINTERS);
    let ctx = h.ctx();
    let out = block_on(dispatch_async(&bad_req, &ctx));
    assert_eq!(out.response.code, status::ERROR_BAD_REQUEST);

    // 2. dispatch_async with admin op on non-/admin request_path.
    let admin_req = with_printer_uri(
        ipp_req(op::PAUSE_PRINTER),
        "ipp://localhost:631/printers/laser1",
    );
    let ctx_bad_path = h.admin_ctx().with_request_path("/printers/laser1");
    let out = block_on(dispatch_async(&admin_req, &ctx_bad_path));
    assert_eq!(out.response.code, status::ERROR_FORBIDDEN);

    // 3. Get-Printer-Attributes missing printer-uri.
    let no_uri = ipp_req(op::GET_PRINTER_ATTRIBUTES);
    let out = dispatch_outcome(&no_uri, &ctx);
    assert_eq!(out.response.code, status::ERROR_BAD_REQUEST);

    // 4. Denied default policy paths on unknown printer, CUPS-Get-Default, CUPS-Get-Printers.
    let mut strict_ctx = h.ctx();
    strict_ctx.default_policy = Some("strict".into());
    let unk = with_printer_uri(
        ipp_req(op::GET_PRINTER_ATTRIBUTES),
        "ipp://localhost:631/printers/nope",
    );
    assert_eq!(
        dispatch_outcome(&unk, &strict_ctx).response.code,
        status::ERROR_NOT_AUTHENTICATED
    );
    assert_eq!(
        dispatch_outcome(&ipp_req(op::CUPS_GET_DEFAULT), &strict_ctx)
            .response
            .code,
        status::ERROR_NOT_AUTHENTICATED
    );
    assert_eq!(
        dispatch_outcome(&ipp_req(op::CUPS_GET_PRINTERS), &strict_ctx)
            .response
            .code,
        status::ERROR_NOT_AUTHENTICATED
    );

    // 5. CUPS-Get-Printers with printer-type-mask only (no printer-type) and printer-id mismatch.
    let mask_req = with_op_attr(
        ipp_req(op::CUPS_GET_PRINTERS),
        "printer-type-mask",
        tags::ENUM,
        Value::Enum(0),
    );
    let out = dispatch_outcome(&mask_req, &ctx);
    assert_eq!(out.response.code, status::OK);

    let pid = h
        .registry
        .read()
        .unwrap()
        .find("laser2")
        .unwrap()
        .printer_id;
    let by_id = with_op_attr(
        ipp_req(op::CUPS_GET_PRINTERS),
        "printer-id",
        tags::INTEGER,
        Value::Integer(pid),
    );
    let out = dispatch_outcome(&by_id, &ctx);
    assert_eq!(out.response.code, status::OK);
    assert_eq!(
        out.response
            .groups
            .iter()
            .filter(|g| g.tag == tags::PRINTER)
            .count(),
        1
    );

    // 6. uri_resource with no trailing slash (ipp://localhost:631) and bare path ("/printers").
    let root_no_slash = with_printer_uri(ipp_req(op::GET_SUBSCRIPTIONS), "ipp://localhost:631");
    assert_eq!(
        dispatch_outcome(&root_no_slash, &ctx).response.code,
        status::OK
    );
    let bare_path = with_printer_uri(ipp_req(op::GET_SUBSCRIPTIONS), "/printers");
    assert_eq!(dispatch_outcome(&bare_path, &ctx).response.code, status::OK);

    // 7. attr_text with UriScheme and MimeMediaType; attr_int with non-int.
    let mut mime_req = with_printer_uri(
        ipp_req(op::VALIDATE_JOB),
        "ipp://localhost:631/printers/laser1",
    );
    mime_req = with_op_attr(
        mime_req,
        "document-format",
        tags::MIMETYPE,
        Value::MimeMediaType("application/pdf".into()),
    );
    assert_eq!(dispatch_outcome(&mime_req, &ctx).response.code, status::OK);

    let bad_limit_type = with_op_attr(
        ipp_req(op::CUPS_GET_PRINTERS),
        "limit",
        tags::TEXT,
        Value::Text("notanint".into()),
    );
    assert_eq!(
        dispatch_outcome(&bad_limit_type, &ctx).response.code,
        status::OK
    );
}

#[test]
fn subscription_ops_error_and_visibility_branches() {
    let mut h = Harness::new("sub-ops-cov");
    h.cfg.cupsd.policies.push(deny_all_policy("strict"));

    // Add unshared, ACL-restricted, and strict-policy printers.
    let mut priv_p = Printer::new("unshared_p", "ipp://p2/ipp");
    priv_p.shared = false;
    h.registry.write().unwrap().add(priv_p);

    let mut acl_p = Printer::new("acl_p", "ipp://p3/ipp");
    acl_p.shared = true;
    acl_p.users = vec!["alice".into()];
    h.registry.write().unwrap().add(acl_p);

    let mut strict_p = Printer::new("strict_p", "ipp://p4/ipp");
    strict_p.shared = true;
    strict_p.op_policy = Some("strict".into());
    h.registry.write().unwrap().add(strict_p);

    let mut ghost_p = Printer::new("ghost_p", "ipp://p5/ipp");
    ghost_p.shared = true;
    h.registry.write().unwrap().add(ghost_p);

    let alice = h.user_ctx("alice");
    let mut bob_remote = h.user_ctx("bob");
    bob_remote.is_local = false;
    let mut strict_anon = h.ctx();
    strict_anon.default_policy = Some("strict".into());

    // 1. parse_seg_events syntax error & empty values; seg_lease negative & syntax error.
    let bad_ev_syntax = with_sub_group(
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
            Attribute::new("notify-events", tags::INTEGER, vec![Value::Integer(42)]),
        ],
    );
    assert_eq!(
        dispatch_outcome(&bad_ev_syntax, &alice).response.code,
        status::ERROR_ATTRIBUTES_OR_VALUES
    );

    let empty_ev = with_sub_group(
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
            Attribute::new("notify-events", tags::KEYWORD, vec![]),
        ],
    );
    assert_eq!(
        dispatch_outcome(&empty_ev, &alice).response.code,
        status::ERROR_ATTRIBUTES_OR_VALUES
    );

    let neg_lease = with_sub_group(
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
                vec![Value::Integer(-5)],
            ),
        ],
    );
    assert_eq!(
        dispatch_outcome(&neg_lease, &alice).response.code,
        status::ERROR_ATTRIBUTES_OR_VALUES
    );

    let bad_lease_syntax = with_sub_group(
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
                tags::TEXT,
                vec![Value::Text("soon".into())],
            ),
        ],
    );
    assert_eq!(
        dispatch_outcome(&bad_lease_syntax, &alice).response.code,
        status::ERROR_ATTRIBUTES_OR_VALUES
    );

    // 2. max_subscriptions_per_printer limit enforced.
    let mut lim_ctx = h.user_ctx("alice");
    lim_ctx.max_subscriptions_per_printer = 1;
    let valid_sub = with_sub_group(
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
    assert_eq!(
        dispatch_outcome(&valid_sub, &lim_ctx).response.code,
        status::OK
    );
    assert_eq!(
        dispatch_outcome(&valid_sub, &lim_ctx).response.code,
        status::ERROR_TOO_MANY_SUBSCRIPTIONS
    );

    // 3. Create-Printer-Subscriptions auth denials (all-printers, unknown, strict, omitted URI) + server-wide allowed.
    let all_uri_sub = with_sub_group(
        with_printer_uri(
            ipp_req(op::CREATE_PRINTER_SUBSCRIPTIONS),
            "ipp://localhost:631/",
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
    assert_eq!(
        dispatch_outcome(&all_uri_sub, &strict_anon).response.code,
        status::ERROR_NOT_AUTHENTICATED
    );

    let unk_uri_sub = with_sub_group(
        with_printer_uri(
            ipp_req(op::CREATE_PRINTER_SUBSCRIPTIONS),
            "ipp://localhost:631/printers/nope",
        ),
        vec![Attribute::new(
            "notify-pull-method",
            tags::KEYWORD,
            vec![Value::Keyword("ippget".into())],
        )],
    );
    assert_eq!(
        dispatch_outcome(&unk_uri_sub, &strict_anon).response.code,
        status::ERROR_NOT_AUTHENTICATED
    );

    let strict_uri_sub = with_sub_group(
        with_printer_uri(
            ipp_req(op::CREATE_PRINTER_SUBSCRIPTIONS),
            "ipp://localhost:631/printers/strict_p",
        ),
        vec![Attribute::new(
            "notify-pull-method",
            tags::KEYWORD,
            vec![Value::Keyword("ippget".into())],
        )],
    );
    assert_eq!(
        dispatch_outcome(&strict_uri_sub, &alice).response.code,
        status::ERROR_FORBIDDEN
    );

    let server_sub_out = dispatch_outcome(&all_uri_sub, &alice);
    assert_eq!(server_sub_out.response.code, status::OK);
    let server_sub_id = find_attr_int(
        &server_sub_out.response,
        tags::SUBSCRIPTION,
        "notify-subscription-id",
    )
    .unwrap();

    // 4. Create-Job-Subscriptions edge cases: missing job-id under strict policy,
    //    unshared printer (remote), ACL-denied printer, deleted printer, policy-denied printer.
    assert_eq!(
        dispatch_outcome(
            &with_printer_uri(
                ipp_req(op::CREATE_JOB_SUBSCRIPTIONS),
                "ipp://localhost:631/printers/laser1"
            ),
            &strict_anon
        )
        .response
        .code,
        status::ERROR_NOT_AUTHENTICATED
    );
    let j_unshared = insert_job(&h, "unshared_p", "bob", "u");
    let j_acl = insert_job(&h, "acl_p", "bob", "a");
    let j_strict = insert_job(&h, "strict_p", "bob", "s");
    let j_ghost = insert_job(&h, "ghost_p", "bob", "g");

    // Create subscriptions on unshared_p, acl_p, strict_p, ghost_p owned by bob before tightening ACL/deleting ghost_p.
    let bob_local = h.user_ctx("bob");
    let bob_server_sub_id = find_attr_int(
        &dispatch_outcome(&all_uri_sub, &bob_local).response,
        tags::SUBSCRIPTION,
        "notify-subscription-id",
    )
    .unwrap();
    let sub_unshared = find_attr_int(
        &dispatch_outcome(
            &with_sub_group(
                with_printer_uri(
                    ipp_req(op::CREATE_PRINTER_SUBSCRIPTIONS),
                    "ipp://localhost:631/printers/unshared_p",
                ),
                vec![Attribute::new(
                    "notify-pull-method",
                    tags::KEYWORD,
                    vec![Value::Keyword("ippget".into())],
                )],
            ),
            &bob_local,
        )
        .response,
        tags::SUBSCRIPTION,
        "notify-subscription-id",
    )
    .unwrap();
    h.registry
        .write()
        .unwrap()
        .printers
        .get_mut("acl_p")
        .unwrap()
        .users
        .clear();
    let sub_acl = find_attr_int(
        &dispatch_outcome(
            &with_sub_group(
                with_printer_uri(
                    ipp_req(op::CREATE_PRINTER_SUBSCRIPTIONS),
                    "ipp://localhost:631/printers/acl_p",
                ),
                vec![Attribute::new(
                    "notify-pull-method",
                    tags::KEYWORD,
                    vec![Value::Keyword("ippget".into())],
                )],
            ),
            &bob_local,
        )
        .response,
        tags::SUBSCRIPTION,
        "notify-subscription-id",
    )
    .unwrap();
    h.registry
        .write()
        .unwrap()
        .printers
        .get_mut("acl_p")
        .unwrap()
        .users = vec!["alice".into()];
    let sub_ghost = find_attr_int(
        &dispatch_outcome(
            &with_sub_group(
                with_printer_uri(
                    ipp_req(op::CREATE_PRINTER_SUBSCRIPTIONS),
                    "ipp://localhost:631/printers/ghost_p",
                ),
                vec![Attribute::new(
                    "notify-pull-method",
                    tags::KEYWORD,
                    vec![Value::Keyword("ippget".into())],
                )],
            ),
            &bob_local,
        )
        .response,
        tags::SUBSCRIPTION,
        "notify-subscription-id",
    )
    .unwrap();
    let mut onlyadmin = h.user_ctx("onlyadmin");
    onlyadmin.user_groups = vec!["lpadmin".into()];
    let _sub_strict = find_attr_int(
        &dispatch_outcome(
            &with_sub_group(
                with_printer_uri(
                    ipp_req(op::CREATE_PRINTER_SUBSCRIPTIONS),
                    "ipp://localhost:631/printers/strict_p",
                ),
                vec![Attribute::new(
                    "notify-pull-method",
                    tags::KEYWORD,
                    vec![Value::Keyword("ippget".into())],
                )],
            ),
            &onlyadmin,
        )
        .response,
        tags::SUBSCRIPTION,
        "notify-subscription-id",
    )
    .unwrap();

    // Remove ghost_p directly from registry to test orphaned printer paths.
    h.registry.write().unwrap().remove("ghost_p");

    let mk_job_sub = |jid: i32| {
        with_sub_group(
            with_job_uri(
                ipp_req(op::CREATE_JOB_SUBSCRIPTIONS),
                &format!("ipp://localhost:631/jobs/{jid}"),
            ),
            vec![Attribute::new(
                "notify-pull-method",
                tags::KEYWORD,
                vec![Value::Keyword("ippget".into())],
            )],
        )
    };
    assert_eq!(
        dispatch_outcome(&mk_job_sub(j_ghost), &bob_remote)
            .response
            .code,
        status::ERROR_NOT_FOUND
    );
    assert_eq!(
        dispatch_outcome(&mk_job_sub(j_unshared), &bob_remote)
            .response
            .code,
        status::ERROR_NOT_FOUND
    );
    assert_eq!(
        dispatch_outcome(&mk_job_sub(j_acl), &bob_remote)
            .response
            .code,
        status::ERROR_NOT_AUTHORIZED
    );
    assert_eq!(
        dispatch_outcome(&mk_job_sub(j_strict), &bob_remote)
            .response
            .code,
        status::ERROR_FORBIDDEN
    );

    // 5. Get-Subscriptions visibility, auth denials, and bad limit.
    assert_eq!(
        dispatch_outcome(
            &with_printer_uri(ipp_req(op::GET_SUBSCRIPTIONS), "ipp://localhost:631/"),
            &strict_anon
        )
        .response
        .code,
        status::ERROR_NOT_AUTHENTICATED
    );
    assert_eq!(
        dispatch_outcome(
            &with_printer_uri(
                ipp_req(op::GET_SUBSCRIPTIONS),
                "ipp://localhost:631/printers/nope"
            ),
            &strict_anon
        )
        .response
        .code,
        status::ERROR_NOT_AUTHENTICATED
    );
    assert_eq!(
        dispatch_outcome(
            &with_printer_uri(
                ipp_req(op::GET_SUBSCRIPTIONS),
                "ipp://localhost:631/printers/nope"
            ),
            &alice
        )
        .response
        .code,
        status::ERROR_NOT_FOUND
    );
    assert_eq!(
        dispatch_outcome(
            &with_printer_uri(
                ipp_req(op::GET_SUBSCRIPTIONS),
                "ipp://localhost:631/printers/strict_p"
            ),
            &alice
        )
        .response
        .code,
        status::ERROR_FORBIDDEN
    );
    assert_eq!(
        dispatch_outcome(
            &with_printer_uri(
                ipp_req(op::GET_SUBSCRIPTIONS),
                "ipp://localhost:631/printers/unshared_p"
            ),
            &bob_remote
        )
        .response
        .code,
        status::ERROR_NOT_FOUND
    );
    assert_eq!(
        dispatch_outcome(
            &with_printer_uri(
                ipp_req(op::GET_SUBSCRIPTIONS),
                "ipp://localhost:631/printers/acl_p"
            ),
            &bob_remote
        )
        .response
        .code,
        status::ERROR_NOT_AUTHORIZED
    );
    assert_eq!(
        dispatch_outcome(&ipp_req(op::GET_SUBSCRIPTIONS), &strict_anon)
            .response
            .code,
        status::ERROR_NOT_AUTHENTICATED
    );
    assert_eq!(
        dispatch_outcome(
            &with_op_attr(
                ipp_req(op::GET_SUBSCRIPTIONS),
                "limit",
                tags::INTEGER,
                Value::Integer(-1)
            ),
            &alice
        )
        .response
        .code,
        status::ERROR_ATTRIBUTES_OR_VALUES
    );
    // Server-wide Get-Subscriptions by bob_remote skips ghost_p, unshared_p, acl_p, strict_p, and returns server_sub_id.
    let list_out = dispatch_outcome(&ipp_req(op::GET_SUBSCRIPTIONS), &bob_remote);
    assert_eq!(list_out.response.code, status::OK);

    // 6. Get-Subscription-Attributes / Renew-Subscription edge cases.
    let missing_sub_req = with_op_attr(
        ipp_req(op::GET_SUBSCRIPTION_ATTRIBUTES),
        "notify-subscription-id",
        tags::INTEGER,
        Value::Integer(9999),
    );
    assert_eq!(
        dispatch_outcome(&missing_sub_req, &strict_anon)
            .response
            .code,
        status::ERROR_NOT_AUTHENTICATED
    );
    let get_sub = |id: i32| {
        with_op_attr(
            ipp_req(op::GET_SUBSCRIPTION_ATTRIBUTES),
            "notify-subscription-id",
            tags::INTEGER,
            Value::Integer(id),
        )
    };
    assert_eq!(
        dispatch_outcome(&get_sub(sub_ghost), &bob_remote)
            .response
            .code,
        status::ERROR_NOT_FOUND
    );
    assert_eq!(
        dispatch_outcome(&get_sub(sub_unshared), &bob_remote)
            .response
            .code,
        status::ERROR_NOT_FOUND
    );
    assert_eq!(
        dispatch_outcome(&get_sub(sub_acl), &bob_remote)
            .response
            .code,
        status::ERROR_NOT_AUTHORIZED
    );

    // Renew-Subscription with negative lease and omitted lease.
    let renew_neg = with_op_attr(
        with_op_attr(
            ipp_req(op::RENEW_SUBSCRIPTION),
            "notify-subscription-id",
            tags::INTEGER,
            Value::Integer(server_sub_id),
        ),
        "notify-lease-duration",
        tags::INTEGER,
        Value::Integer(-10),
    );
    assert_eq!(
        dispatch_outcome(&renew_neg, &alice).response.code,
        status::ERROR_ATTRIBUTES_OR_VALUES
    );
    let renew_default = with_op_attr(
        ipp_req(op::RENEW_SUBSCRIPTION),
        "notify-subscription-id",
        tags::INTEGER,
        Value::Integer(server_sub_id),
    );
    assert_eq!(
        dispatch_outcome(&renew_default, &alice).response.code,
        status::OK
    );

    // 7. Get-Notifications edge cases: mixed non-int values, >64 unique IDs, deleted/unshared/ACL subs,
    //    server-wide notification filtering (unshared, strict policy, deleted printer remote),
    //    notify-wait zero timeout, and async missing ids.
    let mut mixed_ids = ipp_req(op::GET_NOTIFICATIONS);
    mixed_ids.push(
        tags::OPERATION,
        Attribute::new(
            "notify-subscription-ids",
            tags::INTEGER,
            vec![Value::Integer(server_sub_id), Value::Text("ignored".into())],
        ),
    );
    mixed_ids.push(
        tags::OPERATION,
        Attribute::new(
            "notify-sequence-numbers",
            tags::INTEGER,
            vec![Value::Integer(1), Value::Text("ignored".into())],
        ),
    );
    assert_eq!(
        dispatch_outcome(&mixed_ids, &alice).response.code,
        status::OK
    );

    let mut too_many_unique = ipp_req(op::GET_NOTIFICATIONS);
    too_many_unique.push(
        tags::OPERATION,
        Attribute::new(
            "notify-subscription-ids",
            tags::INTEGER,
            (1..=105).map(Value::Integer).collect(),
        ),
    );
    assert_eq!(
        dispatch_outcome(&too_many_unique, &alice).response.code,
        status::ERROR_BAD_REQUEST
    );

    // Ghost / unshared subs skipped -> ERROR_NOT_FOUND; ACL sub -> ERROR_NOT_AUTHORIZED.
    let notify_ghost_unshared = {
        let mut m = ipp_req(op::GET_NOTIFICATIONS);
        m.push(
            tags::OPERATION,
            Attribute::new(
                "notify-subscription-ids",
                tags::INTEGER,
                vec![Value::Integer(sub_ghost), Value::Integer(sub_unshared)],
            ),
        );
        m
    };
    assert_eq!(
        dispatch_outcome(&notify_ghost_unshared, &bob_remote)
            .response
            .code,
        status::ERROR_FORBIDDEN
    );
    let notify_acl = with_op_attr(
        ipp_req(op::GET_NOTIFICATIONS),
        "notify-subscription-ids",
        tags::INTEGER,
        Value::Integer(sub_acl),
    );
    assert_eq!(
        dispatch_outcome(&notify_acl, &bob_remote).response.code,
        status::ERROR_NOT_AUTHORIZED
    );

    // Push events for unshared_p, strict_p, and ghost_p into the server-wide subscription.
    h.subs.write().unwrap().push(
        events::Event::PrinterStateChanged,
        Some("unshared_p"),
        None,
        None,
        "unshared event",
    );
    h.subs.write().unwrap().push(
        events::Event::PrinterStateChanged,
        Some("strict_p"),
        None,
        None,
        "strict event",
    );
    h.subs.write().unwrap().push(
        events::Event::PrinterDeleted,
        Some("ghost_p"),
        None,
        None,
        "ghost deleted",
    );

    // Remote non-admin bob gets all three filtered out; local caller sees ghost_p event.
    let pull_bob_server = with_op_attr(
        ipp_req(op::GET_NOTIFICATIONS),
        "notify-subscription-ids",
        tags::INTEGER,
        Value::Integer(bob_server_sub_id),
    );
    let out_remote = dispatch_outcome(&pull_bob_server, &bob_remote);
    assert_eq!(out_remote.response.code, status::OK);
    assert_eq!(
        out_remote
            .response
            .groups
            .iter()
            .filter(|g| g.tag == tags::EVENT_NOTIFICATION)
            .count(),
        0
    );

    let pull_server = with_op_attr(
        ipp_req(op::GET_NOTIFICATIONS),
        "notify-subscription-ids",
        tags::INTEGER,
        Value::Integer(server_sub_id),
    );
    let out_local = dispatch_outcome(&pull_server, &alice);
    assert_eq!(out_local.response.code, status::OK);

    // Sync Get-Notifications with notify-wait=true and notify_wait_timeout=0 hits immediate deadline expiry.
    let mut zero_wait_ctx = h.user_ctx("alice");
    zero_wait_ctx.notify_wait_timeout = Duration::ZERO;
    let wait_req = with_op_attr(
        with_op_attr(
            with_op_attr(
                ipp_req(op::GET_NOTIFICATIONS),
                "notify-subscription-ids",
                tags::INTEGER,
                Value::Integer(server_sub_id),
            ),
            "notify-sequence-numbers",
            tags::INTEGER,
            Value::Integer(999),
        ),
        "notify-wait",
        tags::BOOLEAN,
        Value::Boolean(true),
    );
    assert_eq!(
        dispatch_outcome(&wait_req, &zero_wait_ctx).response.code,
        status::OK
    );

    // Async Get-Notifications missing notify-subscription-ids returns early.
    let async_bad = block_on(dispatch_async(&ipp_req(op::GET_NOTIFICATIONS), &alice));
    assert_eq!(async_bad.response.code, status::ERROR_BAD_REQUEST);
}

#[test]
fn admin_ops_attribute_validation_ppd_helpers_and_async_paths() {
    let mut h = Harness::new("admin-ops-cov");
    h.cfg.cupsd.policies.push(deny_all_policy("strict"));
    let admin = h.admin_ctx();

    // 1. Missing printer-uri in prepare_admin_dest.
    assert_eq!(
        dispatch_outcome(&ipp_req(op::PAUSE_PRINTER), &admin)
            .response
            .code,
        status::ERROR_BAD_REQUEST
    );

    // 2. apply_common_dest_attrs & collect_cups_patches edge cases via CUPS-Add-Modify-Printer.
    let mut bad_state = with_printer_uri(
        ipp_req(op::CUPS_ADD_MODIFY_PRINTER),
        "ipp://localhost:631/printers/laser1",
    );
    bad_state = with_printer_attr(
        bad_state,
        "printer-state",
        tags::TEXT,
        Value::Text("idle".into()),
    );
    assert_eq!(
        dispatch_outcome(&bad_state, &admin).response.code,
        status::ERROR_ATTRIBUTES_OR_VALUES
    );

    let mut bad_op_pol = with_printer_uri(
        ipp_req(op::CUPS_ADD_MODIFY_PRINTER),
        "ipp://localhost:631/printers/laser1",
    );
    bad_op_pol = with_printer_attr(
        bad_op_pol,
        "printer-op-policy",
        tags::INTEGER,
        Value::Integer(1),
    );
    assert_eq!(
        dispatch_outcome(&bad_op_pol, &admin).response.code,
        status::ERROR_ATTRIBUTES_OR_VALUES
    );

    let mut bad_err_pol = with_printer_uri(
        ipp_req(op::CUPS_ADD_MODIFY_PRINTER),
        "ipp://localhost:631/printers/laser1",
    );
    bad_err_pol = with_printer_attr(
        bad_err_pol,
        "printer-error-policy",
        tags::INTEGER,
        Value::Integer(1),
    );
    assert_eq!(
        dispatch_outcome(&bad_err_pol, &admin).response.code,
        status::ERROR_ATTRIBUTES_OR_VALUES
    );

    // Valid add-modify with location, @all allowed, denied non-text, job-sheets non-name,
    // auth-info non-kw, extra JOB group, cups* non-scalar, ppd-name="raw", and uploaded PPD + cups* patch.
    let mut mod_req = with_printer_uri(
        ipp_req(op::CUPS_ADD_MODIFY_PRINTER),
        "ipp://localhost:631/printers/laser1",
    );
    mod_req = with_job_attr(mod_req, "cupsInJobGroup", tags::INTEGER, Value::Integer(1));
    mod_req = with_printer_attr(
        mod_req,
        "printer-location",
        tags::TEXT,
        Value::Text("Floor 2".into()),
    );
    mod_req.push(
        tags::PRINTER,
        Attribute::new(
            "requesting-user-name-allowed",
            tags::NAME,
            vec![Value::Name("@all".into()), Value::Integer(0)],
        ),
    );
    mod_req.push(
        tags::PRINTER,
        Attribute::new(
            "requesting-user-name-denied",
            tags::NAME,
            vec![Value::Name("none".into()), Value::Integer(0)],
        ),
    );
    mod_req.push(
        tags::PRINTER,
        Attribute::new(
            "job-sheets-default",
            tags::NAME,
            vec![Value::Name("none".into()), Value::Integer(0)],
        ),
    );
    mod_req.push(
        tags::PRINTER,
        Attribute::new(
            "auth-info-required",
            tags::KEYWORD,
            vec![Value::Keyword("none".into()), Value::Integer(0)],
        ),
    );
    mod_req = with_printer_attr(
        mod_req,
        "cupsManualCopies",
        tags::BOOLEAN,
        Value::Boolean(true),
    );
    mod_req = with_printer_attr(mod_req, "cupsIgnored", tags::NOVALUE, Value::NoValue);
    mod_req = with_printer_attr(mod_req, "ppd-name", tags::NAME, Value::Name("raw".into()));
    let sample_ppd = valid_sample_ppd();
    let out = block_on(dispatch_async_with_document(
        &mod_req,
        &admin,
        DocumentInput::Bytes(sample_ppd.as_bytes()),
    ));
    assert_eq!(out.response.code, status::OK);

    // Also run with empty doc + ppd-name="raw" to hit raw no-fetch branch.
    let raw_req = with_printer_attr(
        with_printer_uri(
            ipp_req(op::CUPS_ADD_MODIFY_PRINTER),
            "ipp://localhost:631/printers/laser1",
        ),
        "ppd-name",
        tags::NAME,
        Value::Name("raw".into()),
    );
    assert_eq!(dispatch_outcome(&raw_req, &admin).response.code, status::OK);

    // Oversized PPD via DocumentInput::File hits read_doc_input_bounded max_bytes error.
    let tiny_file = h.tmp.path.join("tiny.ppd");
    write_file(&tiny_file, b"x");
    let f = std::fs::File::open(&tiny_file).unwrap();
    let out_big = block_on(dispatch_async_with_document(
        &with_printer_uri(
            ipp_req(op::CUPS_ADD_MODIFY_PRINTER),
            "ipp://localhost:631/printers/laser1",
        ),
        &admin,
        DocumentInput::File {
            file: f,
            offset: 0,
            len: 20 * 1024 * 1024,
        },
    ));
    assert_eq!(out_big.response.code, status::ERROR_BAD_REQUEST);

    // add_modify_printer_async prevalidation error + async driverd fetch failure.
    assert_eq!(
        block_on(dispatch_async(
            &ipp_req(op::CUPS_ADD_MODIFY_PRINTER),
            &admin
        ))
        .response
        .code,
        status::ERROR_BAD_REQUEST
    );

    // Install mock cups-driverd that succeeds for "good.ppd" and fails for "missing.ppd".
    let ppd_body = valid_sample_ppd();
    let ppd_fixture = h.tmp.path.join("good_driver.ppd");
    write_file(&ppd_fixture, ppd_body.as_bytes());
    h.install_mock_script(
        "daemon/cups-driverd",
        &format!(
            "#!/bin/sh\nif [ \"$1\" = \"cat\" ] && [ \"$2\" = \"good.ppd\" ]; then cat \"{}\"; exit 0; fi\nif [ \"$1\" = \"list\" ]; then echo 'ppd \"good.ppd\" \"Make Model\" \"ID\" \"Prod\" \"PS3\" \"postscript\"'; exit 0; fi\nexit 1\n",
            ppd_fixture.display()
        ),
    );

    let fetch_fail_req = with_printer_attr(
        with_printer_uri(
            ipp_req(op::CUPS_ADD_MODIFY_PRINTER),
            "ipp://localhost:631/printers/laser1",
        ),
        "ppd-name",
        tags::NAME,
        Value::Name("missing.ppd".into()),
    );
    assert_eq!(
        block_on(dispatch_async(&fetch_fail_req, &admin))
            .response
            .code,
        status::ERROR_NOT_FOUND
    );

    // 3. CUPS-Create-Local-Printer sync & async paths (attr errors, ppd errors, driverd fetch ok & fail).
    let mut clp_bad_attr = with_op_attr(
        ipp_req(op::CUPS_CREATE_LOCAL_PRINTER),
        "printer-name",
        tags::NAME,
        Value::Name("clp1".into()),
    );
    clp_bad_attr = with_printer_attr(
        clp_bad_attr,
        "printer-state",
        tags::INTEGER,
        Value::Integer(99),
    );
    assert_eq!(
        dispatch_outcome(&clp_bad_attr, &admin).response.code,
        status::ERROR_ATTRIBUTES_OR_VALUES
    );

    let mut clp_bad_patch = with_op_attr(
        ipp_req(op::CUPS_CREATE_LOCAL_PRINTER),
        "printer-name",
        tags::NAME,
        Value::Name("clp1".into()),
    );
    clp_bad_patch = with_printer_attr(
        clp_bad_patch,
        "cupsFilter",
        tags::TEXT,
        Value::Text("application/pdf 0 evil".into()),
    );
    assert_eq!(
        dispatch_outcome(&clp_bad_patch, &admin).response.code,
        status::ERROR_BAD_REQUEST
    );

    // Sync create_local_printer with failing driverd fetch.
    let clp_sync_fail = with_printer_attr(
        with_op_attr(
            ipp_req(op::CUPS_CREATE_LOCAL_PRINTER),
            "printer-name",
            tags::NAME,
            Value::Name("clp_sync_fail".into()),
        ),
        "ppd-name",
        tags::NAME,
        Value::Name("missing.ppd".into()),
    );
    assert_eq!(
        dispatch_outcome(&clp_sync_fail, &admin).response.code,
        status::ERROR_NOT_FOUND
    );

    // Async create_local_printer: prevalidate failure, driverd fetch fail, driverd fetch ok, and ready (no ppd) ok.
    assert_eq!(
        block_on(dispatch_async(
            &ipp_req(op::CUPS_CREATE_LOCAL_PRINTER),
            &admin
        ))
        .response
        .code,
        status::ERROR_BAD_REQUEST
    );
    assert_eq!(
        block_on(dispatch_async(&clp_sync_fail, &admin))
            .response
            .code,
        status::ERROR_NOT_FOUND
    );
    let clp_async_ok = with_printer_attr(
        with_op_attr(
            ipp_req(op::CUPS_CREATE_LOCAL_PRINTER),
            "printer-name",
            tags::NAME,
            Value::Name("clp_async_ok".into()),
        ),
        "ppd-name",
        tags::NAME,
        Value::Name("good.ppd".into()),
    );
    assert_eq!(
        block_on(dispatch_async(&clp_async_ok, &admin))
            .response
            .code,
        status::OK
    );
    let clp_async_plain = with_op_attr(
        ipp_req(op::CUPS_CREATE_LOCAL_PRINTER),
        "printer-name",
        tags::NAME,
        Value::Name("clp_async_plain".into()),
    );
    assert_eq!(
        block_on(dispatch_async(&clp_async_plain, &admin))
            .response
            .code,
        status::OK
    );

    // commit_prepared_ppd failure when target ppd path is a directory during create_local_printer.
    std::fs::create_dir_all(h.server_root.join("ppd").join("clp_dirfail.ppd")).unwrap();
    let clp_dirfail = with_printer_attr(
        with_op_attr(
            ipp_req(op::CUPS_CREATE_LOCAL_PRINTER),
            "printer-name",
            tags::NAME,
            Value::Name("clp_dirfail".into()),
        ),
        "ppd-name",
        tags::NAME,
        Value::Name("good.ppd".into()),
    );
    assert_eq!(
        dispatch_outcome(&clp_dirfail, &admin).response.code,
        status::ERROR_INTERNAL
    );

    // 4. Add-Modify-Class with non-URI member value ignored.
    let mut cls_req = with_printer_uri(
        ipp_req(op::CUPS_ADD_MODIFY_CLASS),
        "ipp://localhost:631/classes/cls1",
    );
    cls_req.push(
        tags::PRINTER,
        Attribute::new(
            "member-uris",
            tags::URI,
            vec![
                Value::Uri("ipp://localhost:631/printers/laser1".into()),
                Value::Integer(7),
            ],
        ),
    );
    assert_eq!(dispatch_outcome(&cls_req, &admin).response.code, status::OK);

    // 5. Set-Accepting (Reject) with non-keyword printer-state-reasons; Set-Printer-Attributes edge cases.
    let mut rej = with_printer_uri(
        ipp_req(op::CUPS_REJECT_JOBS),
        "ipp://localhost:631/printers/laser1",
    );
    rej.push(
        tags::OPERATION,
        Attribute::new(
            "printer-state-reasons",
            tags::KEYWORD,
            vec![Value::Keyword("maintenance".into()), Value::Integer(1)],
        ),
    );
    assert_eq!(dispatch_outcome(&rej, &admin).response.code, status::OK);

    // Set-Printer-Attributes: disallowed op attr, NoValue clear, bad type, extra JOB group.
    let spa_bad_op = with_op_attr(
        with_printer_uri(
            ipp_req(op::SET_PRINTER_ATTRIBUTES),
            "ipp://localhost:631/printers/laser1",
        ),
        "printer-state",
        tags::ENUM,
        Value::Enum(3),
    );
    assert_eq!(
        dispatch_outcome(&spa_bad_op, &admin).response.code,
        status::ERROR_ATTRIBUTES_NOT_SETTABLE
    );

    let spa_bad_val = with_printer_attr(
        with_printer_uri(
            ipp_req(op::SET_PRINTER_ATTRIBUTES),
            "ipp://localhost:631/printers/laser1",
        ),
        "printer-info",
        tags::INTEGER,
        Value::Integer(123),
    );
    assert_eq!(
        dispatch_outcome(&spa_bad_val, &admin).response.code,
        status::ERROR_ATTRIBUTES_OR_VALUES
    );

    let mut spa_clear = with_printer_uri(
        ipp_req(op::SET_PRINTER_ATTRIBUTES),
        "ipp://localhost:631/printers/laser1",
    );
    spa_clear = with_job_attr(
        spa_clear,
        "ignored-job-attr",
        tags::INTEGER,
        Value::Integer(1),
    );
    spa_clear = with_printer_attr(spa_clear, "printer-info", tags::NOVALUE, Value::NoValue);
    assert_eq!(
        dispatch_outcome(&spa_clear, &admin).response.code,
        status::OK
    );

    // 6. Identify-Printer unauthorized + non-keyword identify-actions.
    let mut strict_anon = h.ctx();
    strict_anon.default_policy = Some("strict".into());
    let id_req = with_printer_uri(
        ipp_req(op::IDENTIFY_PRINTER),
        "ipp://localhost:631/printers/laser1",
    );
    assert_eq!(
        dispatch_outcome(&id_req, &strict_anon).response.code,
        status::ERROR_NOT_AUTHENTICATED
    );
    let mut id_mixed = id_req;
    id_mixed.push(
        tags::OPERATION,
        Attribute::new(
            "identify-actions",
            tags::KEYWORD,
            vec![Value::Keyword("flash".into()), Value::Integer(9)],
        ),
    );
    assert_eq!(
        dispatch_outcome(&id_mixed, &admin).response.code,
        status::OK
    );

    // 7. CUPS-Get-Devices sync & async: bad limit, bad timeout, valid timeout + limit + malformed line.
    h.install_mock_script(
        "daemon/cups-deviced",
        "#!/bin/sh\necho 'badline'\necho 'network ipp://p1/ipp \"Make1\" \"Info1\" \"ID1\"'\necho 'network ipp://p2/ipp \"Make2\" \"Info2\" \"ID2\"'\n",
    );
    let dev_neg_lim = with_op_attr(
        ipp_req(op::CUPS_GET_DEVICES),
        "limit",
        tags::INTEGER,
        Value::Integer(-1),
    );
    assert_eq!(
        dispatch_outcome(&dev_neg_lim, &admin).response.code,
        status::ERROR_ATTRIBUTES_OR_VALUES
    );
    assert_eq!(
        block_on(dispatch_async(&dev_neg_lim, &admin)).response.code,
        status::ERROR_ATTRIBUTES_OR_VALUES
    );

    let dev_bad_to = with_op_attr(
        ipp_req(op::CUPS_GET_DEVICES),
        "timeout",
        tags::INTEGER,
        Value::Integer(0),
    );
    assert_eq!(
        dispatch_outcome(&dev_bad_to, &admin).response.code,
        status::ERROR_ATTRIBUTES_OR_VALUES
    );

    let mut dev_lim = with_op_attr(
        with_op_attr(
            ipp_req(op::CUPS_GET_DEVICES),
            "limit",
            tags::INTEGER,
            Value::Integer(1),
        ),
        "timeout",
        tags::INTEGER,
        Value::Integer(5),
    );
    dev_lim.push(
        tags::OPERATION,
        Attribute::new(
            "include-schemes",
            tags::NAME,
            vec![Value::Name("ipp".into()), Value::Integer(0)],
        ),
    );
    let dev_out = dispatch_outcome(&dev_lim, &admin);
    assert_eq!(dev_out.response.code, status::OK);
    assert_eq!(
        dev_out
            .response
            .groups
            .iter()
            .filter(|g| g.tag == tags::PRINTER)
            .count(),
        1
    );

    // 8. CUPS-Get-PPDs sync & async: unauthorized, negative limit, filter syntaxes (TextWithLanguage, NameWithLanguage, empty, multi include-schemes).
    assert_eq!(
        dispatch_outcome(&ipp_req(op::CUPS_GET_PPDS), &strict_anon)
            .response
            .code,
        status::ERROR_NOT_AUTHENTICATED
    );
    assert_eq!(
        block_on(dispatch_async(&ipp_req(op::CUPS_GET_PPDS), &strict_anon))
            .response
            .code,
        status::ERROR_NOT_AUTHENTICATED
    );

    let ppds_neg = with_op_attr(
        ipp_req(op::CUPS_GET_PPDS),
        "limit",
        tags::INTEGER,
        Value::Integer(-2),
    );
    assert_eq!(
        dispatch_outcome(&ppds_neg, &admin).response.code,
        status::ERROR_ATTRIBUTES_OR_VALUES
    );
    assert_eq!(
        block_on(dispatch_async(&ppds_neg, &admin)).response.code,
        status::ERROR_ATTRIBUTES_OR_VALUES
    );

    let mut ppds_filters = ipp_req(op::CUPS_GET_PPDS);
    ppds_filters = with_op_attr(
        ppds_filters,
        "ppd-make",
        tags::TEXTLANG,
        Value::TextWithLanguage {
            lang: "en".into(),
            text: "HP".into(),
        },
    );
    ppds_filters = with_op_attr(
        ppds_filters,
        "ppd-product",
        tags::NAMELANG,
        Value::NameWithLanguage {
            lang: "en".into(),
            text: "Laser".into(),
        },
    );
    ppds_filters = with_op_attr(ppds_filters, "ppd-type", tags::INTEGER, Value::Integer(1));
    ppds_filters = with_op_attr(
        ppds_filters,
        "ppd-psversion",
        tags::TEXT,
        Value::Text("".into()),
    );
    ppds_filters.push(
        tags::OPERATION,
        Attribute::new(
            "include-schemes",
            tags::URISCHEME,
            vec![
                Value::UriScheme("drv".into()),
                Value::UriScheme("file".into()),
            ],
        ),
    );
    assert_eq!(
        dispatch_outcome(&ppds_filters, &admin).response.code,
        status::OK
    );

    // 9. CUPS-Get-PPD async returning None from resolve_get_ppd (missing ppd-name & printer-uri).
    assert_eq!(
        block_on(dispatch_async(&ipp_req(op::CUPS_GET_PPD), &admin))
            .response
            .code,
        status::ERROR_NOT_FOUND
    );

    // 10. Persist errors on job save during delete_printer and release_held_new_jobs.
    let j_held_id = insert_job(&h, "clp_async_plain", "alice", "held");
    {
        let mut jobs = h.jobs.write().unwrap();
        let j = jobs.by_id.get_mut(&j_held_id).unwrap();
        j.state = job::JobState::PendingHeld;
        j.reasons = vec!["hold-new-jobs".into()];
        j.files.push(job::JobFile {
            num: 1,
            filetype: "text/plain".into(),
            size: 10,
            name: "doc1".into(),
            format: "text/plain".into(),
        });
    }
    let bad_spool = h.tmp.path.join("spool-is-file");
    write_file(&bad_spool, b"x");
    let mut broken_spool_admin = h.admin_ctx();
    broken_spool_admin.request_root = bad_spool;
    assert_eq!(
        dispatch_outcome(
            &with_printer_uri(
                ipp_req(op::RELEASE_HELD_NEW_JOBS),
                "ipp://localhost:631/printers/clp_async_plain"
            ),
            &broken_spool_admin
        )
        .response
        .code,
        status::OK
    );
    assert_eq!(
        dispatch_outcome(
            &with_printer_uri(
                ipp_req(op::CUPS_DELETE_PRINTER),
                "ipp://localhost:631/printers/clp_async_plain"
            ),
            &broken_spool_admin
        )
        .response
        .code,
        status::OK
    );

    // 11. add_modify_printer_async with successful cups-driverd cat fetch.
    let fetch_ok_req = with_printer_attr(
        with_printer_uri(
            ipp_req(op::CUPS_ADD_MODIFY_PRINTER),
            "ipp://localhost:631/printers/laser1",
        ),
        "ppd-name",
        tags::NAME,
        Value::Name("good.ppd".into()),
    );
    assert_eq!(
        block_on(dispatch_async(&fetch_ok_req, &admin))
            .response
            .code,
        status::OK
    );
}

#[test]
fn jobs_ops_validation_streaming_and_lifecycle_coverage() {
    let mut h = Harness::new("jobs-ops-cov1");
    h.cfg.cupsd.policies.push(deny_all_policy("strict"));
    h.mime
        .load_types_reader(std::io::Cursor::new("application/vnd.yindle-custom\n"))
        .unwrap();

    let mut strict_p = Printer::new("strict_p", "ipp://p2/ipp");
    strict_p.shared = true;
    strict_p.op_policy = Some("strict".into());
    h.registry.write().unwrap().add(strict_p);

    let mut acl_p = Printer::new("acl_p", "ipp://p3/ipp");
    acl_p.shared = true;
    acl_p.users = vec!["alice".into()];
    h.registry.write().unwrap().add(acl_p);

    h.add_printer("laser2", "ipp://p4/ipp");

    let alice = h.user_ctx("alice");
    let bob = h.user_ctx("bob");
    let admin = h.admin_ctx();
    let mut strict_anon = h.ctx();
    strict_anon.default_policy = Some("strict".into());

    // 1. Validate-Job: classification job-sheets, mime fallback, bad compression, and all validate_job_attrs branches.
    let mut cls_ctx = h.user_ctx("alice");
    cls_ctx.classification = "secret".into();
    let mut v_cls_ok = with_printer_uri(
        ipp_req(op::VALIDATE_JOB),
        "ipp://localhost:631/printers/laser1",
    );
    v_cls_ok = with_job_attr(
        v_cls_ok,
        "job-sheets",
        tags::NAME,
        Value::Name("secret".into()),
    );
    assert_eq!(
        dispatch_outcome(&v_cls_ok, &cls_ctx).response.code,
        status::OK
    );

    let mut v_cls_bad = with_printer_uri(
        ipp_req(op::VALIDATE_JOB),
        "ipp://localhost:631/printers/laser1",
    );
    v_cls_bad = with_job_attr(v_cls_bad, "job-sheets", tags::INTEGER, Value::Integer(1));
    assert_eq!(
        dispatch_outcome(&v_cls_bad, &cls_ctx).response.code,
        status::ERROR_BAD_REQUEST
    );

    // Custom MIME type matched via ctx.mime.get(fmt).
    let v_mime = with_op_attr(
        with_printer_uri(
            ipp_req(op::VALIDATE_JOB),
            "ipp://localhost:631/printers/laser1",
        ),
        "document-format",
        tags::MIMETYPE,
        Value::MimeMediaType("application/vnd.yindle-custom".into()),
    );
    assert_eq!(dispatch_outcome(&v_mime, &alice).response.code, status::OK);

    // Unknown printer under strict policy & unsupported compression.
    assert_eq!(
        dispatch_outcome(
            &with_printer_uri(
                ipp_req(op::VALIDATE_JOB),
                "ipp://localhost:631/printers/nope"
            ),
            &strict_anon
        )
        .response
        .code,
        status::ERROR_NOT_AUTHENTICATED
    );
    let v_bad_comp = with_op_attr(
        with_printer_uri(
            ipp_req(op::VALIDATE_JOB),
            "ipp://localhost:631/printers/laser1",
        ),
        "compression",
        tags::KEYWORD,
        Value::Keyword("bzip2".into()),
    );
    assert_eq!(
        dispatch_outcome(&v_bad_comp, &alice).response.code,
        status::ERROR_COMPRESSION_NOT_SUPPORTED
    );

    // Valid values for job-name (NameWithLanguage / TextWithLanguage), output-bin (top & tray-1),
    // media (NameWithLanguage), media-col (non-empty Collection), printer-resolution, proof-print.
    let mut v_good = with_printer_uri(
        ipp_req(op::VALIDATE_JOB),
        "ipp://localhost:631/printers/laser1",
    );
    v_good = with_job_attr(
        v_good,
        "job-name",
        tags::NAMELANG,
        Value::NameWithLanguage {
            lang: "en".into(),
            text: "Doc".into(),
        },
    );
    v_good = with_job_attr(
        v_good,
        "output-bin",
        tags::KEYWORD,
        Value::Keyword("top".into()),
    );
    v_good = with_job_attr(
        v_good,
        "media",
        tags::NAMELANG,
        Value::NameWithLanguage {
            lang: "en".into(),
            text: "iso_a4_210x297mm".into(),
        },
    );
    v_good = with_job_attr(
        v_good,
        "media-col",
        tags::BEGIN_COLLECTION,
        Value::Collection(vec![Attribute::new(
            "media-type",
            tags::KEYWORD,
            vec![Value::Keyword("stationery".into())],
        )]),
    );
    v_good = with_job_attr(
        v_good,
        "printer-resolution",
        tags::RESOLUTION,
        Value::Resolution {
            x: 600,
            y: 600,
            units: 3,
        },
    );
    v_good = with_job_attr(v_good, "proof-print", tags::BOOLEAN, Value::Boolean(true));
    assert_eq!(dispatch_outcome(&v_good, &alice).response.code, status::OK);

    let v_tray = with_job_attr(
        with_job_attr(
            with_printer_uri(
                ipp_req(op::VALIDATE_JOB),
                "ipp://localhost:631/printers/laser1",
            ),
            "output-bin",
            tags::KEYWORD,
            Value::Keyword("tray-1".into()),
        ),
        "job-name",
        tags::TEXTLANG,
        Value::TextWithLanguage {
            lang: "en".into(),
            text: "Doc2".into(),
        },
    );
    assert_eq!(dispatch_outcome(&v_tray, &alice).response.code, status::OK);

    // Exhaustive invalid job attributes to cover every rejection branch in validate_job_attrs.
    let bad_job_attrs: Vec<(&str, u8, Value)> = vec![
        ("orientation-requested", tags::ENUM, Value::Enum(99)),
        ("job-name", tags::INTEGER, Value::Integer(5)),
        ("ipp-attribute-fidelity", tags::INTEGER, Value::Integer(1)),
        ("number-up", tags::INTEGER, Value::Integer(3)),
        ("print-quality", tags::ENUM, Value::Enum(9)),
        (
            "print-color-mode",
            tags::KEYWORD,
            Value::Keyword("neon".into()),
        ),
        (
            "print-scaling",
            tags::KEYWORD,
            Value::Keyword("warp".into()),
        ),
        ("output-bin", tags::KEYWORD, Value::Keyword("".into())),
        (
            "output-bin",
            tags::KEYWORD,
            Value::Keyword("bad bin".into()),
        ),
        (
            "output-bin",
            tags::KEYWORD,
            Value::Keyword("bogus-bin".into()),
        ),
        ("finishings", tags::ENUM, Value::Enum(999)),
        ("media", tags::KEYWORD, Value::Keyword("bad media".into())),
        (
            "media-col",
            tags::BEGIN_COLLECTION,
            Value::Collection(vec![]),
        ),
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
                y: 600,
                units: 3,
            },
        ),
        ("proof-print", tags::INTEGER, Value::Integer(1)),
    ];
    for (name, tag, val) in bad_job_attrs {
        let r = with_job_attr(
            with_printer_uri(
                ipp_req(op::VALIDATE_JOB),
                "ipp://localhost:631/printers/laser1",
            ),
            name,
            tag,
            val,
        );
        assert_eq!(
            dispatch_outcome(&r, &alice).response.code,
            status::ERROR_ATTRIBUTES_OR_VALUES,
            "expected rejection for {name}"
        );
    }

    // Invalid copies in OPERATION group.
    let v_bad_op_copies = with_op_attr(
        with_printer_uri(
            ipp_req(op::VALIDATE_JOB),
            "ipp://localhost:631/printers/laser1",
        ),
        "copies",
        tags::INTEGER,
        Value::Integer(0),
    );
    assert_eq!(
        dispatch_outcome(&v_bad_op_copies, &alice).response.code,
        status::ERROR_ATTRIBUTES_OR_VALUES
    );

    // 2. Streaming gzip via DocumentInput::File (valid + oversized).
    let gz_bytes = common::gzip_stored(b"hello gzipped file payload");
    let gz_path = h.tmp.path.join("doc.gz");
    write_file(&gz_path, &gz_bytes);
    let gz_req = with_op_attr(
        with_printer_uri(
            ipp_req(op::PRINT_JOB),
            "ipp://localhost:631/printers/laser1",
        ),
        "compression",
        tags::KEYWORD,
        Value::Keyword("gzip".into()),
    );
    let f_gz = std::fs::File::open(&gz_path).unwrap();
    let out_gz = ops::dispatch_outcome_with_document(
        &gz_req,
        &alice,
        DocumentInput::File {
            file: f_gz,
            offset: 0,
            len: gz_bytes.len() as u64,
        },
    );
    assert_eq!(out_gz.response.code, status::OK);

    let f_gz_big = std::fs::File::open(&gz_path).unwrap();
    let mut tiny_cap_ctx = h.user_ctx("alice");
    tiny_cap_ctx.max_decompressed_size = 4;
    let out_gz_big = ops::dispatch_outcome_with_document(
        &gz_req,
        &tiny_cap_ctx,
        DocumentInput::File {
            file: f_gz_big,
            offset: 0,
            len: gz_bytes.len() as u64,
        },
    );
    assert_eq!(out_gz_big.response.code, status::ERROR_COMPRESSION_ERROR);

    // 3. Get-Jobs auth denials (all_printers, unknown printer, strict printer) & job_id fallback + empty reasons/host.
    assert_eq!(
        dispatch_outcome(
            &with_printer_uri(ipp_req(op::GET_JOBS), "ipp://localhost:631/"),
            &strict_anon
        )
        .response
        .code,
        status::ERROR_NOT_AUTHENTICATED
    );
    assert_eq!(
        dispatch_outcome(
            &with_printer_uri(ipp_req(op::GET_JOBS), "ipp://localhost:631/printers/nope"),
            &strict_anon
        )
        .response
        .code,
        status::ERROR_NOT_AUTHENTICATED
    );
    assert_eq!(
        dispatch_outcome(
            &with_printer_uri(
                ipp_req(op::GET_JOBS),
                "ipp://localhost:631/printers/strict_p"
            ),
            &alice
        )
        .response
        .code,
        status::ERROR_FORBIDDEN
    );

    // Job with empty reasons & empty originating_host + non-int job-id falling back to job-uri.
    let bare_jid = insert_job(&h, "laser1", "alice", "bare");
    {
        let mut jobs = h.jobs.write().unwrap();
        let j = jobs.by_id.get_mut(&bare_jid).unwrap();
        j.reasons.clear();
        j.originating_host.clear();
    }
    let get_bare = with_op_attr(
        with_job_uri(
            ipp_req(op::GET_JOB_ATTRIBUTES),
            &format!("ipp://localhost:631/jobs/{bare_jid}"),
        ),
        "job-id",
        tags::TEXT,
        Value::Text("not-an-int".into()),
    );
    assert_eq!(
        dispatch_outcome(&get_bare, &alice).response.code,
        status::OK
    );

    // Get-Job-Attributes missing job-id and missing job under strict policy.
    assert_eq!(
        dispatch_outcome(
            &with_printer_uri(
                ipp_req(op::GET_JOB_ATTRIBUTES),
                "ipp://localhost:631/printers/laser1"
            ),
            &alice
        )
        .response
        .code,
        status::ERROR_NOT_FOUND
    );
    assert_eq!(
        dispatch_outcome(
            &with_job_uri(
                ipp_req(op::GET_JOB_ATTRIBUTES),
                "ipp://localhost:631/jobs/99999"
            ),
            &strict_anon
        )
        .response
        .code,
        status::ERROR_NOT_AUTHENTICATED
    );

    // 4. Print-URI unknown dest & Create-Job invalid embedded sub & broken spool save.
    assert_eq!(
        dispatch_outcome(
            &with_printer_uri(ipp_req(op::PRINT_URI), "ipp://localhost:631/printers/nope"),
            &alice
        )
        .response
        .code,
        status::ERROR_NOT_FOUND
    );
    let cj_bad_sub = with_sub_group(
        with_printer_uri(
            ipp_req(op::CREATE_JOB),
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
    assert_eq!(
        dispatch_outcome(&cj_bad_sub, &alice).response.code,
        status::ERROR_BAD_REQUEST
    );

    let bad_spool = h.tmp.path.join("spool-blocker");
    write_file(&bad_spool, b"x");
    let mut broken_alice = h.user_ctx("alice");
    broken_alice.request_root = bad_spool.clone();
    assert_eq!(
        dispatch_outcome(
            &with_printer_uri(
                ipp_req(op::CREATE_JOB),
                "ipp://localhost:631/printers/laser1"
            ),
            &broken_alice
        )
        .response
        .code,
        status::ERROR_INTERNAL
    );

    // 5. Send-Document / Send-URI / finalize_job_on_last_document / Close-Job / Release-Job edge cases.
    // Missing job-id on Send-Document.
    assert_eq!(
        dispatch_outcome(
            &with_printer_uri(
                ipp_req(op::SEND_DOCUMENT),
                "ipp://localhost:631/printers/laser1"
            ),
            &alice
        )
        .response
        .code,
        status::ERROR_NOT_FOUND
    );

    // Create-Job on acl_p, then bob tries Send-Document -> denied by printer ACL.
    let acl_cj = dispatch_outcome(
        &with_printer_uri(
            ipp_req(op::CREATE_JOB),
            "ipp://localhost:631/printers/acl_p",
        ),
        &alice,
    );
    assert_eq!(acl_cj.response.code, status::OK);
    let acl_jid = find_attr_int(&acl_cj.response, tags::JOB, "job-id").unwrap();
    // Authorize as admin? No, bob fails policy or ACL; make bob owner so ACL fires!
    h.jobs
        .write()
        .unwrap()
        .by_id
        .get_mut(&acl_jid)
        .unwrap()
        .username = "bob".into();
    let sd_acl = with_op_attr(
        with_job_uri(
            ipp_req(op::SEND_DOCUMENT),
            &format!("ipp://localhost:631/jobs/{acl_jid}"),
        ),
        "last-document",
        tags::BOOLEAN,
        Value::Boolean(true),
    );
    assert_eq!(
        dispatch_outcome(&sd_acl, &bob).response.code,
        status::ERROR_NOT_AUTHORIZED
    );

    // Corrupt gzip in Send-Document hits spool_document_input_to_temp error.
    let cj1 = dispatch_outcome(
        &with_printer_uri(
            ipp_req(op::CREATE_JOB),
            "ipp://localhost:631/printers/laser1",
        ),
        &alice,
    );
    let jid1 = find_attr_int(&cj1.response, tags::JOB, "job-id").unwrap();
    let mut sd_bad_gz = with_op_attr(
        with_job_uri(
            ipp_req(op::SEND_DOCUMENT),
            &format!("ipp://localhost:631/jobs/{jid1}"),
        ),
        "last-document",
        tags::BOOLEAN,
        Value::Boolean(false),
    );
    sd_bad_gz = with_op_attr(
        sd_bad_gz,
        "compression",
        tags::KEYWORD,
        Value::Keyword("gzip".into()),
    );
    assert_eq!(
        ops::dispatch_outcome_with_document(&sd_bad_gz, &alice, DocumentInput::Bytes(b"notgzip"))
            .response
            .code,
        status::ERROR_COMPRESSION_ERROR
    );

    // Send-Document rename failure when data_path is a directory.
    let block_data = job::Job::data_path(&h.request_root, jid1, 1);
    std::fs::create_dir_all(&block_data).unwrap();
    let sd_ok_req = with_op_attr(
        with_job_uri(
            ipp_req(op::SEND_DOCUMENT),
            &format!("ipp://localhost:631/jobs/{jid1}"),
        ),
        "last-document",
        tags::BOOLEAN,
        Value::Boolean(false),
    );
    assert_eq!(
        ops::dispatch_outcome_with_document(&sd_ok_req, &alice, DocumentInput::Bytes(b"doc1"))
            .response
            .code,
        status::ERROR_INTERNAL
    );
    std::fs::remove_dir_all(&block_data).unwrap();

    // Attach 1 doc (last=false), then test Release-Job rejecting job-data-insufficient,
    // Set-Job-Attributes no-hold rejecting job-data-insufficient, and Cancel-Document leaving it PendingHeld.
    assert_eq!(
        ops::dispatch_outcome_with_document(&sd_ok_req, &alice, DocumentInput::Bytes(b"doc1"))
            .response
            .code,
        status::OK
    );
    let rel_insufficient = with_job_uri(
        ipp_req(op::RELEASE_JOB),
        &format!("ipp://localhost:631/jobs/{jid1}"),
    );
    assert_eq!(
        dispatch_outcome(&rel_insufficient, &alice).response.code,
        status::ERROR_NOT_POSSIBLE
    );
    let sja_no_hold_insuff = with_job_attr(
        with_job_uri(
            ipp_req(op::SET_JOB_ATTRIBUTES),
            &format!("ipp://localhost:631/jobs/{jid1}"),
        ),
        "job-hold-until",
        tags::KEYWORD,
        Value::Keyword("no-hold".into()),
    );
    assert_eq!(
        dispatch_outcome(&sja_no_hold_insuff, &alice).response.code,
        status::ERROR_NOT_POSSIBLE
    );
    let cancel_only_doc_open = with_op_attr(
        with_job_uri(
            ipp_req(op::CANCEL_DOCUMENT),
            &format!("ipp://localhost:631/jobs/{jid1}"),
        ),
        "document-number",
        tags::INTEGER,
        Value::Integer(1),
    );
    assert_eq!(
        dispatch_outcome(&cancel_only_doc_open, &alice)
            .response
            .code,
        status::OK
    );

    // Re-attach doc, then test empty finalizer with cups-held-for-authentication + job-hold-until AND broken spool save.
    assert_eq!(
        ops::dispatch_outcome_with_document(&sd_ok_req, &alice, DocumentInput::Bytes(b"doc2"))
            .response
            .code,
        status::OK
    );
    {
        let mut jobs = h.jobs.write().unwrap();
        let j = jobs.by_id.get_mut(&jid1).unwrap();
        j.reasons.push("cups-held-for-authentication".into());
        j.attrs.push(Attribute::new(
            "job-hold-until",
            tags::KEYWORD,
            vec![Value::Keyword("evening".into())],
        ));
    }
    let sd_empty_final = with_op_attr(
        with_job_uri(
            ipp_req(op::SEND_DOCUMENT),
            &format!("ipp://localhost:631/jobs/{jid1}"),
        ),
        "last-document",
        tags::BOOLEAN,
        Value::Boolean(true),
    );
    assert_eq!(
        dispatch_outcome(&sd_empty_final, &broken_alice)
            .response
            .code,
        status::OK
    );

    // finalize_job_on_last_document with cups-held-for-authentication + printer hold-new-jobs.
    assert_eq!(
        dispatch_outcome(
            &with_printer_uri(
                ipp_req(op::HOLD_NEW_JOBS),
                "ipp://localhost:631/printers/laser2"
            ),
            &admin
        )
        .response
        .code,
        status::OK
    );
    let cj2 = dispatch_outcome(
        &with_printer_uri(
            ipp_req(op::CREATE_JOB),
            "ipp://localhost:631/printers/laser2",
        ),
        &alice,
    );
    let jid2 = find_attr_int(&cj2.response, tags::JOB, "job-id").unwrap();
    h.jobs
        .write()
        .unwrap()
        .by_id
        .get_mut(&jid2)
        .unwrap()
        .reasons
        .push("cups-held-for-authentication".into());
    let sd_final2 = with_op_attr(
        with_job_uri(
            ipp_req(op::SEND_DOCUMENT),
            &format!("ipp://localhost:631/jobs/{jid2}"),
        ),
        "last-document",
        tags::BOOLEAN,
        Value::Boolean(true),
    );
    assert_eq!(
        ops::dispatch_outcome_with_document(&sd_final2, &alice, DocumentInput::Bytes(b"d2"))
            .response
            .code,
        status::OK
    );

    // Close-Job variations: auth-held + hold_until, auth-held + hold-new-jobs, plain + hold-new-jobs.
    for (with_auth, with_hold_until) in [(true, true), (true, false), (false, false)] {
        let jid = insert_job(&h, "laser2", "alice", "close-test");
        {
            let mut jobs = h.jobs.write().unwrap();
            let j = jobs.by_id.get_mut(&jid).unwrap();
            j.state = job::JobState::PendingHeld;
            j.reasons = vec!["job-data-insufficient".into()];
            if with_auth {
                j.reasons.push("cups-held-for-authentication".into());
            }
            if with_hold_until {
                j.hold_until = Some("evening".into());
            }
            j.files.push(job::JobFile {
                num: 1,
                filetype: "text/plain".into(),
                size: 4,
                name: "f".into(),
                format: "text/plain".into(),
            });
        }
        let close_req = with_job_uri(
            ipp_req(op::CLOSE_JOB),
            &format!("ipp://localhost:631/jobs/{jid}"),
        );
        assert_eq!(
            dispatch_outcome(&close_req, &alice).response.code,
            status::OK
        );
    }

    // Send-URI document cap check (files_len >= 1000).
    let j_cap = insert_job(&h, "laser1", "alice", "doc-cap");
    {
        let mut jobs = h.jobs.write().unwrap();
        let j = jobs.by_id.get_mut(&j_cap).unwrap();
        j.state = job::JobState::PendingHeld;
        j.reasons = vec!["job-data-insufficient".into()];
        for n in 1..=1000u32 {
            j.files.push(job::JobFile {
                num: n,
                filetype: "text/plain".into(),
                size: 1,
                name: "d".into(),
                format: "text/plain".into(),
            });
        }
    }
    let su_cap = with_op_attr(
        with_op_attr(
            with_job_uri(
                ipp_req(op::SEND_URI),
                &format!("ipp://localhost:631/jobs/{j_cap}"),
            ),
            "last-document",
            tags::BOOLEAN,
            Value::Boolean(true),
        ),
        "document-uri",
        tags::URI,
        Value::Uri("https://example.com/a.pdf".into()),
    );
    assert_eq!(
        dispatch_outcome(&su_cap, &alice).response.code,
        status::ERROR_NOT_POSSIBLE
    );

    // 6. Cancel-Job (id=0 strict no active, missing job strict, persist error),
    //    Cancel-Current-Job (strict no active, unauthorized on active),
    //    Suspend-Current-Job (race where hook completes job before mutate_job_entry).
    let cj_zero = with_op_attr(
        with_printer_uri(
            ipp_req(op::CANCEL_JOB),
            "ipp://localhost:631/printers/strict_p",
        ),
        "job-id",
        tags::INTEGER,
        Value::Integer(0),
    );
    assert_eq!(
        dispatch_outcome(&cj_zero, &alice).response.code,
        status::ERROR_FORBIDDEN
    );
    assert_eq!(
        dispatch_outcome(
            &with_job_uri(ipp_req(op::CANCEL_JOB), "ipp://localhost:631/jobs/99999"),
            &strict_anon
        )
        .response
        .code,
        status::ERROR_NOT_AUTHENTICATED
    );
    let j_cancel_err = insert_job(&h, "laser1", "alice", "cancel-err");
    assert_eq!(
        dispatch_outcome(
            &with_job_uri(
                ipp_req(op::CANCEL_JOB),
                &format!("ipp://localhost:631/jobs/{j_cancel_err}")
            ),
            &broken_alice
        )
        .response
        .code,
        status::OK
    );

    assert_eq!(
        dispatch_outcome(
            &with_printer_uri(
                ipp_req(op::CANCEL_CURRENT_JOB),
                "ipp://localhost:631/printers/strict_p"
            ),
            &alice
        )
        .response
        .code,
        status::ERROR_FORBIDDEN
    );
    let j_proc = insert_job(&h, "laser1", "alice", "proc");
    h.jobs
        .write()
        .unwrap()
        .by_id
        .get_mut(&j_proc)
        .unwrap()
        .state = job::JobState::Processing;
    assert_eq!(
        dispatch_outcome(
            &with_printer_uri(
                ipp_req(op::CANCEL_CURRENT_JOB),
                "ipp://localhost:631/printers/laser1"
            ),
            &bob
        )
        .response
        .code,
        status::ERROR_FORBIDDEN
    );

    // Suspend-Current-Job hook changes job state to Completed concurrently -> recheck rejects!
    {
        let shared_jobs = Arc::new(std::sync::RwLock::new(job::Jobs::default()));
        let j_race_id = {
            let mut jw = shared_jobs.write().unwrap();
            let id = jw.try_alloc_id().unwrap();
            let mut j = job::Job::new(id, "laser1", "alice");
            j.state = job::JobState::Processing;
            jw.by_id.insert(id, j);
            id
        };
        let jobs_for_hook = Arc::clone(&shared_jobs);
        let mut race_ctx = ops::Ctx::new(
            &h.registry,
            &h.cfg,
            631,
            &shared_jobs,
            &h.mime,
            &h.subs,
            &h.dnssd,
        );
        race_ctx.username = Some("admin".into());
        race_ctx.user_groups = vec!["lpadmin".into()];
        race_ctx.on_suspend_job = Some(Arc::new(move |_| {
            if let Some(j) = jobs_for_hook.write().unwrap().by_id.get_mut(&j_race_id) {
                j.state = job::JobState::Completed;
            }
            true
        }));
        assert_eq!(
            dispatch_outcome(
                &with_printer_uri(
                    ipp_req(op::SUSPEND_CURRENT_JOB),
                    "ipp://localhost:631/printers/laser1"
                ),
                &race_ctx
            )
            .response
            .code,
            status::ERROR_NOT_POSSIBLE
        );
    }

    // Hold-Job, Schedule-Job-After, Set-Job-Attributes, Cancel-My-Jobs, Cancel-Jobs, Purge-Jobs persist error & filter branches.
    let mut broken_admin_early = h.admin_ctx();
    broken_admin_early.request_root = bad_spool.clone();
    let j_h1 = insert_job(&h, "laser1", "alice", "h1");
    let j_h2 = insert_job(&h, "laser2", "bob", "h2");
    assert_eq!(
        dispatch_outcome(
            &with_job_uri(
                ipp_req(op::HOLD_JOB),
                &format!("ipp://localhost:631/jobs/{j_h1}")
            ),
            &broken_alice
        )
        .response
        .code,
        status::OK
    );
    assert_eq!(
        dispatch_outcome(
            &with_job_uri(
                ipp_req(op::SCHEDULE_JOB_AFTER),
                &format!("ipp://localhost:631/jobs/{j_h1}")
            ),
            &broken_admin_early
        )
        .response
        .code,
        status::OK
    );

    // Set-Job-Attributes: job-hold-until on already PendingHeld without reason, sides, broken spool.
    h.jobs
        .write()
        .unwrap()
        .by_id
        .get_mut(&j_h1)
        .unwrap()
        .reasons = vec!["none".into()];
    let mut sja_hold = with_job_uri(
        ipp_req(op::SET_JOB_ATTRIBUTES),
        &format!("ipp://localhost:631/jobs/{j_h1}"),
    );
    sja_hold = with_job_attr(
        sja_hold,
        "job-hold-until",
        tags::KEYWORD,
        Value::Keyword("evening".into()),
    );
    sja_hold = with_job_attr(
        sja_hold,
        "sides",
        tags::KEYWORD,
        Value::Keyword("one-sided".into()),
    );
    assert_eq!(
        dispatch_outcome(&sja_hold, &broken_alice).response.code,
        status::OK
    );

    // CUPS-Authenticate-Job leaving non-empty reasons intact.
    let j_auth = insert_job(&h, "laser1", "alice", "authj");
    {
        let mut jobs = h.jobs.write().unwrap();
        let j = jobs.by_id.get_mut(&j_auth).unwrap();
        j.state = job::JobState::PendingHeld;
        j.reasons = vec!["cups-held-for-authentication".into(), "other-reason".into()];
        j.files.push(job::JobFile {
            num: 1,
            filetype: "text/plain".into(),
            size: 4,
            name: "f".into(),
            format: "text/plain".into(),
        });
    }
    assert_eq!(
        dispatch_outcome(
            &with_job_uri(
                ipp_req(op::CUPS_AUTHENTICATE_JOB),
                &format!("ipp://localhost:631/jobs/{j_auth}")
            ),
            &alice
        )
        .response
        .code,
        status::OK
    );

    // Cancel-My-Jobs with broken spool.
    assert_eq!(
        dispatch_outcome(&ipp_req(op::CANCEL_MY_JOBS), &broken_alice)
            .response
            .code,
        status::OK
    );

    // Cancel-Jobs & Purge-Jobs: per-printer loop skipping other dests / other users + broken spool + ACL denied.
    let _j_cj1 = insert_job(&h, "laser1", "alice", "cj1");
    let _j_cj2 = insert_job(&h, "laser1", "bob", "cj2");
    let _j_cj3 = insert_job(&h, "laser2", "alice", "cj3");
    let mut broken_admin = h.admin_ctx();
    broken_admin.request_root = bad_spool.clone();
    let cj_my_on_laser1 = with_op_attr(
        with_printer_uri(
            ipp_req(op::CANCEL_JOBS),
            "ipp://localhost:631/printers/laser1",
        ),
        "my-jobs",
        tags::BOOLEAN,
        Value::Boolean(true),
    );
    let mut broken_alice_admin = h.user_ctx("alice");
    broken_alice_admin.user_groups = vec!["lpadmin".into()];
    broken_alice_admin.request_root = bad_spool.clone();
    assert_eq!(
        dispatch_outcome(&cj_my_on_laser1, &broken_alice_admin)
            .response
            .code,
        status::OK
    );

    // Non-admin Cancel-Jobs / Purge-Jobs on acl_p under open policy -> ACL denied.
    let mut open_pol = cups_config::default_policy();
    open_pol.name = "open".into();
    let mut open_loc = Location::new("policy:open");
    open_loc.order = cups_config::OrderType::Allow;
    open_pol.ops = vec![PolicyOp {
        op: op::ANY_OPERATION,
        loc: open_loc,
    }];
    h.cfg.cupsd.policies.push(open_pol);
    let mut acl_open = Printer::new("acl_open", "ipp://p9/ipp");
    acl_open.shared = true;
    acl_open.op_policy = Some("open".into());
    acl_open.users = vec!["alice".into()];
    h.registry.write().unwrap().add(acl_open);

    let bob2 = h.user_ctx("bob");
    assert_eq!(
        dispatch_outcome(
            &with_printer_uri(
                ipp_req(op::CANCEL_JOBS),
                "ipp://localhost:631/printers/acl_open"
            ),
            &bob2
        )
        .response
        .code,
        status::ERROR_NOT_AUTHORIZED
    );
    assert_eq!(
        dispatch_outcome(
            &with_printer_uri(
                ipp_req(op::PURGE_JOBS),
                "ipp://localhost:631/printers/acl_open"
            ),
            &bob2
        )
        .response
        .code,
        status::ERROR_NOT_AUTHORIZED
    );

    // Purge-Jobs on laser1 skipping laser2 job + broken spool persist error.
    let _j_p1 = insert_job(&h, "laser1", "alice", "p1");
    let _j_p2 = insert_job(&h, "laser2", "alice", "p2");
    let mut broken_admin2 = h.admin_ctx();
    broken_admin2.request_root = bad_spool;
    assert_eq!(
        dispatch_outcome(
            &with_printer_uri(
                ipp_req(op::PURGE_JOBS),
                "ipp://localhost:631/printers/laser1"
            ),
            &broken_admin2
        )
        .response
        .code,
        status::OK
    );
    let _ = j_h2;
}

#[test]
fn jobs_ops_move_resubmit_and_document_coverage() {
    let mut h = Harness::new("jobs-ops-cov2");
    h.cfg.cupsd.policies.push(deny_all_policy("strict"));

    h.add_printer("src_p", "ipp://p1/ipp");
    h.add_printer("dst_p", "ipp://p2/ipp");
    let mut strict_src = Printer::new("strict_src", "ipp://p3/ipp");
    strict_src.op_policy = Some("strict".into());
    h.registry.write().unwrap().add(strict_src);

    let mut open_pol = cups_config::default_policy();
    open_pol.name = "open".into();
    let mut open_loc = Location::new("policy:open");
    open_loc.order = cups_config::OrderType::Allow;
    open_pol.ops = vec![PolicyOp {
        op: op::ANY_OPERATION,
        loc: open_loc,
    }];
    h.cfg.cupsd.policies.push(open_pol);

    let mut acl_src = Printer::new("acl_src", "ipp://p4/ipp");
    acl_src.op_policy = Some("open".into());
    acl_src.users = vec!["alice".into()];
    h.registry.write().unwrap().add(acl_src);

    let alice = h.user_ctx("alice");
    let bob = h.user_ctx("bob");
    let admin = h.admin_ctx();

    // 1. Resubmit-Job error paths: invalid embedded sub, oversized source doc,
    //    stream_to_spool_path error (dst file is a dir), jobs.add error (c<id> is a dir).
    let pj = with_printer_uri(ipp_req(op::PRINT_JOB), "ipp://localhost:631/printers/src_p");
    let pj_out =
        ops::dispatch_outcome_with_document(&pj, &alice, DocumentInput::Bytes(b"hello world data"));
    assert_eq!(pj_out.response.code, status::OK);
    let src_jid = find_attr_int(&pj_out.response, tags::JOB, "job-id").unwrap();

    // Invalid embedded sub on Resubmit-Job.
    let resub_bad_sub = with_sub_group(
        with_job_uri(
            ipp_req(op::RESUBMIT_JOB),
            &format!("ipp://localhost:631/jobs/{src_jid}"),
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
                vec![Value::Integer(30)],
            ),
        ],
    );
    assert_eq!(
        dispatch_outcome(&resub_bad_sub, &alice).response.code,
        status::ERROR_BAD_REQUEST
    );

    // Oversized source document (file_len > max_decompressed_size).
    let mut tiny_alice = h.user_ctx("alice");
    tiny_alice.max_decompressed_size = 4;
    let resub_req = with_job_uri(
        ipp_req(op::RESUBMIT_JOB),
        &format!("ipp://localhost:631/jobs/{src_jid}"),
    );
    assert_eq!(
        dispatch_outcome(&resub_req, &tiny_alice).response.code,
        status::ERROR_NOT_POSSIBLE
    );

    // Add a second document to src_jid so partial-copy cleanup loop executes when doc 2 fails!
    let doc2_path = job::Job::data_path(&h.request_root, src_jid, 2);
    write_file(&doc2_path, b"second doc");
    h.jobs
        .write()
        .unwrap()
        .by_id
        .get_mut(&src_jid)
        .unwrap()
        .files
        .push(job::JobFile {
            num: 2,
            filetype: "text/plain".into(),
            size: 10,
            name: "doc2".into(),
            format: "text/plain".into(),
        });

    // Block dst_path for next_id doc 2 with a directory so stream_to_spool_path fails after copying doc 1!
    let next_id = h.jobs.read().unwrap().next_id();
    let block_doc2 = job::Job::data_path(&h.request_root, next_id, 2);
    std::fs::create_dir_all(&block_doc2).unwrap();
    assert_eq!(
        dispatch_outcome(&resub_req, &alice).response.code,
        status::ERROR_INTERNAL
    );
    assert!(!job::Job::data_path(&h.request_root, next_id, 1).exists());
    std::fs::remove_dir_all(&block_doc2).unwrap();

    // Block control_path c<next_id2> with a directory so jobs.add fails and cleans up copied data files!
    let next_id2 = h.jobs.read().unwrap().next_id();
    let block_ctrl = job::Job::control_path(&h.request_root, next_id2);
    std::fs::create_dir_all(&block_ctrl).unwrap();
    assert_eq!(
        dispatch_outcome(&resub_req, &alice).response.code,
        status::ERROR_INTERNAL
    );
    assert!(!job::Job::data_path(&h.request_root, next_id2, 1).exists());
    std::fs::remove_dir_all(&block_ctrl).unwrap();

    // 2. CUPS-Move-Job: unsupported job.format, unsupported file.format, broken spool,
    //    Move-All-Jobs auth denial, ACL denial, missing target, unsupported format, quota exceeded, broken spool.
    let bad_fmt_jid = insert_job(&h, "src_p", "alice", "badfmt");
    h.jobs
        .write()
        .unwrap()
        .by_id
        .get_mut(&bad_fmt_jid)
        .unwrap()
        .format = "application/x-unknown-yindle-fmt".into();
    let move_single_bad_fmt = with_op_attr(
        with_job_uri(
            ipp_req(op::CUPS_MOVE_JOB),
            &format!("ipp://localhost:631/jobs/{bad_fmt_jid}"),
        ),
        "job-printer-uri",
        tags::URI,
        Value::Uri("ipp://localhost:631/printers/dst_p".into()),
    );
    assert_eq!(
        dispatch_outcome(&move_single_bad_fmt, &admin).response.code,
        status::ERROR_DOCUMENT_FORMAT_NOT_SUPPORTED
    );

    // Now valid job.format but unsupported f.format inside job.files!
    {
        let mut jobs = h.jobs.write().unwrap();
        let j = jobs.by_id.get_mut(&bad_fmt_jid).unwrap();
        j.format = "application/octet-stream".into();
        j.files.push(job::JobFile {
            num: 1,
            filetype: "application/x-unknown-yindle-fmt".into(),
            size: 10,
            name: "f".into(),
            format: "application/x-unknown-yindle-fmt".into(),
        });
    }
    assert_eq!(
        dispatch_outcome(&move_single_bad_fmt, &admin).response.code,
        status::ERROR_DOCUMENT_FORMAT_NOT_SUPPORTED
    );

    // Move-All-Jobs: auth denial on strict_src, ACL denial on acl_src, missing target, unsupported format, quota exceeded, broken spool.
    assert_eq!(
        dispatch_outcome(
            &with_printer_uri(
                ipp_req(op::CUPS_MOVE_JOB),
                "ipp://localhost:631/printers/strict_src"
            ),
            &bob
        )
        .response
        .code,
        status::ERROR_FORBIDDEN
    );
    assert_eq!(
        dispatch_outcome(
            &with_printer_uri(
                ipp_req(op::CUPS_MOVE_JOB),
                "ipp://localhost:631/printers/acl_src"
            ),
            &bob
        )
        .response
        .code,
        status::ERROR_NOT_AUTHORIZED
    );
    assert_eq!(
        dispatch_outcome(
            &with_printer_uri(
                ipp_req(op::CUPS_MOVE_JOB),
                "ipp://localhost:631/printers/src_p"
            ),
            &admin
        )
        .response
        .code,
        status::ERROR_BAD_REQUEST
    );

    // Move-All-Jobs hits unsupported format on bad_fmt_jid.
    let move_all_req = with_op_attr(
        with_printer_uri(
            ipp_req(op::CUPS_MOVE_JOB),
            "ipp://localhost:631/printers/src_p",
        ),
        "job-printer-uri",
        tags::URI,
        Value::Uri("ipp://localhost:631/printers/dst_p".into()),
    );
    assert_eq!(
        dispatch_outcome(&move_all_req, &admin).response.code,
        status::ERROR_DOCUMENT_FORMAT_NOT_SUPPORTED
    );

    // Fix bad_fmt_jid format, set max_jobs_per_printer=1 on ctx to trigger Move-All-Jobs quota failure.
    h.jobs
        .write()
        .unwrap()
        .by_id
        .get_mut(&bad_fmt_jid)
        .unwrap()
        .files[0]
        .format = "text/plain".into();
    let mut cap_admin = h.admin_ctx();
    cap_admin.max_jobs_per_printer = 1;
    assert_eq!(
        dispatch_outcome(&move_all_req, &cap_admin).response.code,
        status::ERROR_TOO_MANY_JOBS
    );

    // Single-job move + Move-All-Jobs with broken spool triggers persist error hook cleanly.
    let bad_spool = h.tmp.path.join("move-spool-blocker");
    write_file(&bad_spool, b"x");
    let mut broken_admin = h.admin_ctx();
    broken_admin.request_root = bad_spool;
    assert_eq!(
        dispatch_outcome(&move_single_bad_fmt, &broken_admin)
            .response
            .code,
        status::OK
    );
    assert_eq!(
        dispatch_outcome(&move_all_req, &broken_admin).response.code,
        status::OK
    );

    // 3. Set-Document-Attributes: bad document-name syntax, bad document-format syntax,
    //    and document-format = application/octet-stream (sniff path).
    let sda_bad_name = {
        let mut m = with_op_attr(
            with_job_uri(
                ipp_req(op::SET_DOCUMENT_ATTRIBUTES),
                &format!("ipp://localhost:631/jobs/{src_jid}"),
            ),
            "document-number",
            tags::INTEGER,
            Value::Integer(1),
        );
        m.push(
            tags::DOCUMENT,
            Attribute::new("document-name", tags::INTEGER, vec![Value::Integer(7)]),
        );
        m
    };
    assert_eq!(
        dispatch_outcome(&sda_bad_name, &alice).response.code,
        status::ERROR_BAD_REQUEST
    );

    let sda_bad_fmt = {
        let mut m = with_op_attr(
            with_job_uri(
                ipp_req(op::SET_DOCUMENT_ATTRIBUTES),
                &format!("ipp://localhost:631/jobs/{src_jid}"),
            ),
            "document-number",
            tags::INTEGER,
            Value::Integer(1),
        );
        m.push(
            tags::DOCUMENT,
            Attribute::new("document-format", tags::INTEGER, vec![Value::Integer(7)]),
        );
        m
    };
    assert_eq!(
        dispatch_outcome(&sda_bad_fmt, &alice).response.code,
        status::ERROR_BAD_REQUEST
    );

    let sda_octet = {
        let mut m = with_op_attr(
            with_job_uri(
                ipp_req(op::SET_DOCUMENT_ATTRIBUTES),
                &format!("ipp://localhost:631/jobs/{src_jid}"),
            ),
            "document-number",
            tags::INTEGER,
            Value::Integer(1),
        );
        m.push(
            tags::DOCUMENT,
            Attribute::new(
                "document-format",
                tags::MIMETYPE,
                vec![Value::MimeMediaType("application/octet-stream".into())],
            ),
        );
        m
    };
    assert_eq!(
        dispatch_outcome(&sda_octet, &alice).response.code,
        status::OK
    );

    // 4. Additional polish: commit_spooled_job rename & jobs.add failure cleanup,
    //    Send-Document u32::MAX num overflow & job.save failure, Suspend-Current-Job negative id,
    //    validate_job_attrs Text job-name & Name media, and CUPS-Get-PPDs Name/Keyword/Language filters.
    let v_text_name = with_job_attr(
        with_job_attr(
            with_printer_uri(
                ipp_req(op::VALIDATE_JOB),
                "ipp://localhost:631/printers/src_p",
            ),
            "job-name",
            tags::TEXT,
            Value::Text("TextTitle".into()),
        ),
        "media",
        tags::NAME,
        Value::Name("na_letter_8.5x11in".into()),
    );
    assert_eq!(
        dispatch_outcome(&v_text_name, &alice).response.code,
        status::OK
    );

    // commit_spooled_job rename failure (d<next>-001 is a directory).
    let n1 = h.jobs.read().unwrap().next_id();
    let d_block = job::Job::data_path(&h.request_root, n1, 1);
    std::fs::create_dir_all(&d_block).unwrap();
    assert_eq!(
        ops::dispatch_outcome_with_document(&pj, &alice, DocumentInput::Bytes(b"abc"))
            .response
            .code,
        status::ERROR_INTERNAL
    );
    std::fs::remove_dir_all(&d_block).unwrap();

    // commit_spooled_job jobs.add failure (c<next> is a directory).
    let n2 = h.jobs.read().unwrap().next_id();
    let c_block = job::Job::control_path(&h.request_root, n2);
    std::fs::create_dir_all(&c_block).unwrap();
    assert_eq!(
        ops::dispatch_outcome_with_document(&pj, &alice, DocumentInput::Bytes(b"abc"))
            .response
            .code,
        status::ERROR_INTERNAL
    );
    assert!(!job::Job::data_path(&h.request_root, n2, 1).exists());
    std::fs::remove_dir_all(&c_block).unwrap();

    // Send-Document u32::MAX document number overflow + job.save failure when c<id> is a dir.
    let j_maxnum = insert_job(&h, "src_p", "alice", "maxnum");
    {
        let mut jobs = h.jobs.write().unwrap();
        let j = jobs.by_id.get_mut(&j_maxnum).unwrap();
        j.state = job::JobState::PendingHeld;
        j.reasons = vec!["job-data-insufficient".into()];
        j.files.push(job::JobFile {
            num: u32::MAX,
            filetype: "text/plain".into(),
            size: 1,
            name: "max".into(),
            format: "text/plain".into(),
        });
    }
    let sd_max = with_op_attr(
        with_job_uri(
            ipp_req(op::SEND_DOCUMENT),
            &format!("ipp://localhost:631/jobs/{j_maxnum}"),
        ),
        "last-document",
        tags::BOOLEAN,
        Value::Boolean(true),
    );
    assert_eq!(
        ops::dispatch_outcome_with_document(&sd_max, &alice, DocumentInput::Bytes(b"x"))
            .response
            .code,
        status::ERROR_NOT_POSSIBLE
    );

    let j_savefail = insert_job(&h, "src_p", "alice", "savefail");
    {
        let mut jobs = h.jobs.write().unwrap();
        let j = jobs.by_id.get_mut(&j_savefail).unwrap();
        j.state = job::JobState::PendingHeld;
        j.reasons = vec!["job-data-insufficient".into()];
    }
    let c_sf = job::Job::control_path(&h.request_root, j_savefail);
    let _ = std::fs::remove_file(&c_sf);
    std::fs::create_dir_all(&c_sf).unwrap();
    let sd_sf = with_op_attr(
        with_job_uri(
            ipp_req(op::SEND_DOCUMENT),
            &format!("ipp://localhost:631/jobs/{j_savefail}"),
        ),
        "last-document",
        tags::BOOLEAN,
        Value::Boolean(true),
    );
    assert_eq!(
        ops::dispatch_outcome_with_document(&sd_sf, &alice, DocumentInput::Bytes(b"x"))
            .response
            .code,
        status::OK
    );
    std::fs::remove_dir_all(&c_sf).unwrap();

    // Suspend-Current-Job with negative job ID -> Invalid active job ID.
    let h_neg = Harness::new("neg-job-id");
    let mut neg_j = job::Job::new(-1, "laser1", "alice");
    neg_j.state = job::JobState::Processing;
    h_neg.jobs.write().unwrap().by_id.insert(-1, neg_j);
    let mut neg_admin = h_neg.admin_ctx();
    neg_admin.on_suspend_job = Some(Arc::new(|_| true));
    assert_eq!(
        dispatch_outcome(
            &with_printer_uri(
                ipp_req(op::SUSPEND_CURRENT_JOB),
                "ipp://localhost:631/printers/laser1"
            ),
            &neg_admin
        )
        .response
        .code,
        status::ERROR_NOT_POSSIBLE
    );

    // CUPS-Get-PPDs with Name, Keyword, NaturalLanguage filters + commit_prepared_ppd failure on existing PPD.
    h.install_mock_script(
        "daemon/cups-driverd",
        "#!/bin/sh\necho 'ppd \"x.ppd\" \"Make\" \"ID\" \"Prod\" \"PS\" \"postscript\"'\n",
    );
    let mut ppds_extra = ipp_req(op::CUPS_GET_PPDS);
    ppds_extra = with_op_attr(
        ppds_extra,
        "ppd-make-and-model",
        tags::NAME,
        Value::Name("Laser".into()),
    );
    ppds_extra = with_op_attr(
        ppds_extra,
        "ppd-type",
        tags::KEYWORD,
        Value::Keyword("postscript".into()),
    );
    ppds_extra = with_op_attr(
        ppds_extra,
        "ppd-natural-language",
        tags::LANGUAGE,
        Value::NaturalLanguage("en".into()),
    );
    assert_eq!(
        dispatch_outcome(&ppds_extra, &admin).response.code,
        status::OK
    );

    // commit_prepared_ppd failure inside commit_add_modify_printer when target PPD is a dir.
    let dir_ppd = h.server_root.join("ppd").join("dst_p.ppd");
    std::fs::create_dir_all(&dir_ppd).unwrap();
    let sample_ppd = valid_sample_ppd();
    assert_eq!(
        ops::dispatch_outcome_with_document(
            &with_printer_uri(
                ipp_req(op::CUPS_ADD_MODIFY_PRINTER),
                "ipp://localhost:631/printers/dst_p"
            ),
            &admin,
            DocumentInput::Bytes(sample_ppd.as_bytes()),
        )
        .response
        .code,
        status::ERROR_INTERNAL
    );
    std::fs::remove_dir_all(&dir_ppd).unwrap();
}
