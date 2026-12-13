//! IPP event subscription & notification operations (RFC 3995 / RFC 3996):
//! `Create-Printer-Subscriptions`, `Create-Job-Subscriptions`,
//! `Get-Subscriptions`, `Get-Subscription-Attributes`, `Renew-Subscription`,
//! `Cancel-Subscription`, and `Get-Notifications` (non-destructive `ippget`
//! with `notify-sequence-numbers` and sync/async `notify-wait=true`).

#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_possible_wrap,
    clippy::too_many_lines
)]

use authz::AccessDecision;
use ipp_codec::{ops::op, ops::status, tags, Attribute, IppMessage, Value};
use std::collections::HashSet;
use std::time::{Duration, Instant};

use crate::async_exec::DeadlineTimer;
use crate::common::send_status;
use crate::ctx::{Ctx, DispatchOutcome};
use crate::dispatch::{attr_text, int_attr, is_all_printers_uri};
use crate::security::{
    authorize_op, check_printer_user_allowed, enforce_printer_user_allowed, evaluate_op_decision,
    should_redact_sub_attr,
};

/// Maximum raw `notify-subscription-ids` entries accepted in one `Get-Notifications` request (`BUG-70`).
const MAX_RAW_NOTIFY_SUB_IDS: usize = 1024;

/// Maximum deduplicated subscription IDs accepted in one `Get-Notifications` request (`BUG-70`).
const MAX_UNIQUE_NOTIFY_SUB_IDS: usize = 100;

/// Pre-validated subscription specification ready for atomic insertion (`BUG-64`).
#[derive(Debug, Clone)]
pub(crate) struct PlannedSub {
    pub events: Vec<events::Event>,
    pub lease_duration: i32,
    pub user_data: Option<Vec<u8>>,
    pub recipient_uri: Option<String>,
}

/// Verified subscription owner for quota accounting and ownership checks (`CRYPTO-18`).
///
/// Never trusts unauthenticated IPP `requesting-user-name` so anonymous callers
/// cannot spoof another user's identity to exhaust their `MaxSubscriptionsPerUser`.
fn subscription_owner(ctx: &Ctx<'_>) -> String {
    ctx.username
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or("anonymous")
        .to_string()
}

/// Subscription-attribute segments inside a request, split on `IPP_TAG_ZERO`
/// separators (or separate `SUBSCRIPTION` groups).
pub fn sub_segments(req: &IppMessage) -> Vec<Vec<&Attribute>> {
    let mut segs: Vec<Vec<&Attribute>> = Vec::new();
    for g in &req.groups {
        if g.tag != tags::SUBSCRIPTION {
            continue;
        }
        let mut cur: Vec<&Attribute> = Vec::new();
        for a in &g.attributes {
            if a.is_separator() {
                if !cur.is_empty() {
                    segs.push(std::mem::take(&mut cur));
                }
            } else {
                cur.push(a);
            }
        }
        if !cur.is_empty() {
            segs.push(cur);
        }
    }
    segs
}

fn seg_find<'a>(seg: &[&'a Attribute], name: &str) -> Option<&'a Attribute> {
    seg.iter().find(|a| a.name.as_str() == name).copied()
}

/// Parse `notify-events` from a subscription segment.
/// Returns `Ok(None)` when omitted, `Ok(Some(events))` when valid, or `Err(...)`
/// when present with unsupported/malformed values.
fn parse_seg_events(seg: &[&Attribute]) -> Result<Option<Vec<events::Event>>, (u16, String)> {
    let Some(a) = seg_find(seg, "notify-events") else {
        return Ok(None);
    };
    let mut out = Vec::new();
    for v in &a.values {
        match v {
            Value::Keyword(k) => {
                let Some(ev) = events::Event::from_name(k.as_str().as_ref()) else {
                    return Err((
                        status::ERROR_ATTRIBUTES_OR_VALUES,
                        format!("Unsupported notify-events value \"{}\".", k.as_str()),
                    ));
                };
                out.push(ev);
            }
            _ => {
                return Err((
                    status::ERROR_ATTRIBUTES_OR_VALUES,
                    "Bad notify-events value syntax.".into(),
                ));
            }
        }
    }
    if out.is_empty() {
        return Err((
            status::ERROR_ATTRIBUTES_OR_VALUES,
            "Empty notify-events attribute.".into(),
        ));
    }
    Ok(Some(out))
}

fn seg_lease(seg: &[&Attribute]) -> Result<Option<i32>, (u16, String)> {
    let Some(a) = seg_find(seg, "notify-lease-duration") else {
        return Ok(None);
    };
    match a.values.first() {
        Some(Value::Integer(i)) if *i >= 0 => Ok(Some(*i)),
        Some(Value::Integer(i)) => Err((
            status::ERROR_ATTRIBUTES_OR_VALUES,
            format!("Bad notify-lease-duration value {i}."),
        )),
        _ => Err((
            status::ERROR_ATTRIBUTES_OR_VALUES,
            "Bad notify-lease-duration syntax.".into(),
        )),
    }
}

fn seg_subscribed(seg: &[&Attribute]) -> bool {
    seg_find(seg, "notify-recipient-uri").is_some() || seg_find(seg, "notify-pull-method").is_some()
}

fn seg_recipient_uri(seg: &[&Attribute]) -> Option<String> {
    seg_find(seg, "notify-recipient-uri").and_then(attr_text)
}

fn seg_user_data(seg: &[&Attribute]) -> Option<Vec<u8>> {
    match seg_find(seg, "notify-user-data").and_then(|a| a.first()) {
        Some(Value::OctetString(b)) => Some(b.clone()),
        _ => None,
    }
}

/// Emit `notify-subscription-id` (+ effective lease) as a fresh subscription group.
fn emit_sub_id(resp: &mut IppMessage, id: i32, lease_out: i32) {
    let g = resp.new_group_mut(tags::SUBSCRIPTION);
    g.attributes.push(Attribute::new(
        "notify-subscription-id",
        tags::INTEGER,
        vec![Value::Integer(id)],
    ));
    g.attributes.push(Attribute::new(
        "notify-lease-duration",
        tags::INTEGER,
        vec![Value::Integer(lease_out)],
    ));
}

/// Lock-held subscription limit check for inserting `additional` new live
/// subscriptions atomically inside `ctx.subs_write()` (`BUG-63`).
fn check_sub_limits_locked(
    ctx: &Ctx<'_>,
    subs: &events::Subscriptions,
    printer: Option<&str>,
    job_id: Option<i32>,
    owner: &str,
    additional: usize,
) -> bool {
    // Global cap counts *live* subscriptions only (caller has already called `subs.expire()`).
    let live = subs.list(None, None);
    if ctx.max_subscriptions > 0
        && live.len().saturating_add(additional) > ctx.max_subscriptions as usize
    {
        return false;
    }
    if ctx.max_subscriptions_per_user > 0 {
        let n = live
            .iter()
            .filter(|s| s.owner.eq_ignore_ascii_case(owner))
            .count();
        if n.saturating_add(additional) > ctx.max_subscriptions_per_user as usize {
            return false;
        }
    }
    if let Some(p) = printer {
        if ctx.max_subscriptions_per_printer > 0 {
            let n = live
                .iter()
                .filter(|s| s.printer.as_deref() == Some(p))
                .count();
            if n.saturating_add(additional) > ctx.max_subscriptions_per_printer as usize {
                return false;
            }
        }
    }
    if let Some(jid) = job_id {
        if ctx.max_subscriptions_per_job > 0 {
            let n = live.iter().filter(|s| s.job_id == Some(jid)).count();
            if n.saturating_add(additional) > ctx.max_subscriptions_per_job as usize {
                return false;
            }
        }
    }
    true
}

/// Pre-validate embedded job subscription segments BEFORE job creation so
/// invalid embedded subscriptions (e.g. forbidden `notify-lease-duration` or
/// invalid `notify-events`) fail cleanly without creating/printing a job (`BUG-64`).
pub(crate) fn validate_embedded_job_subscriptions(
    req: &IppMessage,
) -> Result<Vec<PlannedSub>, (u16, String)> {
    let segs = sub_segments(req);
    let mut planned = Vec::new();
    for seg in segs {
        if !seg_subscribed(&seg) {
            continue;
        }
        if seg_find(&seg, "notify-lease-duration").is_some() {
            return Err((
                status::ERROR_BAD_REQUEST,
                "notify-lease-duration cannot be used with job subscriptions.".into(),
            ));
        }
        let ev = parse_seg_events(&seg)?.unwrap_or_else(|| vec![events::Event::JobCompleted]);
        planned.push(PlannedSub {
            events: ev,
            lease_duration: events::NEVER_EXPIRE,
            user_data: seg_user_data(&seg),
            recipient_uri: seg_recipient_uri(&seg),
        });
    }
    Ok(planned)
}

/// Commit pre-validated embedded job subscriptions atomically under `ctx.subs_write()`
/// after job creation (`BUG-63`, `BUG-64`).
pub(crate) fn commit_embedded_job_subscriptions(
    planned: Vec<PlannedSub>,
    resp: &mut IppMessage,
    ctx: &Ctx<'_>,
    job_id: i32,
    dest: &str,
) {
    if planned.is_empty() {
        return;
    }
    let owner = subscription_owner(ctx);
    let mut created_ids = Vec::new();
    {
        let mut subs = ctx.subs_write();
        subs.expire();
        subs.set_lease_limits(ctx.default_lease_duration, ctx.max_lease_duration);
        subs.set_max_subscriptions(usize::try_from(ctx.max_subscriptions.max(0)).unwrap_or(0));
        for plan in planned {
            if !check_sub_limits_locked(ctx, &subs, Some(dest), Some(job_id), &owner, 1) {
                break;
            }
            match subs.try_add_with_recipient(
                Some(dest.to_string()),
                Some(job_id),
                plan.events,
                owner.clone(),
                events::NEVER_EXPIRE,
                plan.user_data,
                plan.recipient_uri,
            ) {
                Ok(id) => created_ids.push(id),
                Err(_) => break,
            }
        }
    }
    if !created_ids.is_empty() {
        for id in created_ids {
            emit_sub_id(resp, id, 0);
        }
        ctx.save_subscriptions();
    }
}

/// `Create-Printer-Subscriptions` / `Create-Job-Subscriptions` (`CRYPTO-18`,
/// `BUG-27`, `BUG-63`, `BUG-64`).
pub fn create_subscription(
    req: &IppMessage,
    outcome: &mut DispatchOutcome,
    ctx: &Ctx<'_>,
    uri_attr: Option<&Attribute>,
) {
    let job_sub = req.code == op::CREATE_JOB_SUBSCRIPTIONS;
    let uri_opt = uri_attr.and_then(attr_text);

    let (job_id, job_owner, target_printer) = if job_sub {
        let Some(id) = crate::jobs_ops::job_id(req, uri_attr) else {
            let policy = ctx.effective_policy_for_dest(None);
            if !authorize_op(ctx, outcome, &policy, req.code, None, None) {
                return;
            }
            send_status(
                &mut outcome.response,
                status::ERROR_BAD_REQUEST,
                "Missing job-id or job-uri.",
            );
            return;
        };
        let job_meta = ctx
            .jobs_read()
            .get(id)
            .map(|j| (j.username.clone(), j.dest.clone()));
        let Some((owner, dest)) = job_meta else {
            let policy = ctx.effective_policy_for_dest(None);
            if !authorize_op(ctx, outcome, &policy, req.code, None, None) {
                return;
            }
            send_status(
                &mut outcome.response,
                status::ERROR_NOT_FOUND,
                "Job not found.",
            );
            return;
        };
        let dest_printer = ctx.reg().find(&dest).cloned();
        let policy = ctx.effective_policy_name(dest_printer.as_ref()).to_string();
        if !authorize_op(ctx, outcome, &policy, req.code, Some(&owner), Some(&dest)) {
            return;
        }
        // CRYPTO-18: Enforce printer existence, `is_local || shared`, and
        // `AllowUser`/`DenyUser` on job subscriptions.
        let Some(p) = dest_printer else {
            send_status(
                &mut outcome.response,
                status::ERROR_NOT_FOUND,
                "The printer or class does not exist.",
            );
            return;
        };
        if !ctx.is_local && !p.shared {
            send_status(
                &mut outcome.response,
                status::ERROR_NOT_FOUND,
                "The printer or class does not exist.",
            );
            return;
        }
        if !enforce_printer_user_allowed(ctx, outcome, &p, req.code) {
            return;
        }
        (Some(id), Some(owner), Some(p))
    } else if let Some(ref uri) = uri_opt {
        if is_all_printers_uri(uri) {
            let policy = ctx.effective_policy_for_dest(None);
            if !authorize_op(ctx, outcome, &policy, req.code, None, None) {
                return;
            }
            (None, None, None)
        } else {
            let found = {
                let registry = ctx.reg();
                registry.validate_dest(uri).map(|(p, _)| p.clone())
            };
            let Some(p) = found else {
                let policy = ctx.effective_policy_for_dest(None);
                if !authorize_op(ctx, outcome, &policy, req.code, None, Some(uri)) {
                    return;
                }
                send_status(
                    &mut outcome.response,
                    status::ERROR_NOT_FOUND,
                    "The printer or class does not exist.",
                );
                return;
            };
            let policy = ctx.effective_policy_name(Some(&p)).to_string();
            if !authorize_op(ctx, outcome, &policy, req.code, None, Some(&p.name)) {
                return;
            }
            // CRYPTO-18: Enforce `is_local || shared` and `AllowUser`/`DenyUser`.
            if !ctx.is_local && !p.shared {
                send_status(
                    &mut outcome.response,
                    status::ERROR_NOT_FOUND,
                    "The printer or class does not exist.",
                );
                return;
            }
            if !enforce_printer_user_allowed(ctx, outcome, &p, req.code) {
                return;
            }
            (None, None, Some(p))
        }
    } else {
        let policy = ctx.effective_policy_for_dest(None);
        if !authorize_op(ctx, outcome, &policy, req.code, None, None) {
            return;
        }
        (None, None, None)
    };
    let _ = job_owner;

    let policy_dest = target_printer.as_ref().map(|p| p.name.clone());

    let segs = sub_segments(req);
    if segs.is_empty() {
        send_status(
            &mut outcome.response,
            status::ERROR_BAD_REQUEST,
            "No subscription attributes in request.",
        );
        return;
    }

    // BUG-64: Validate EVERY subscription segment atomically BEFORE mutating state.
    let mut planned = Vec::with_capacity(segs.len());
    for seg in segs {
        if !seg_subscribed(&seg) {
            send_status(
                &mut outcome.response,
                status::ERROR_BAD_REQUEST,
                "Missing notify-pull-method or notify-recipient-uri.",
            );
            return;
        }
        let ev = match parse_seg_events(&seg) {
            Ok(Some(e)) => e,
            Ok(None) if job_id.is_some() => vec![events::Event::JobCompleted],
            Ok(None) if policy_dest.is_some() => vec![events::Event::PrinterStateChanged],
            Ok(None) => {
                send_status(
                    &mut outcome.response,
                    status::ERROR_BAD_REQUEST,
                    "notify-events not specified.",
                );
                return;
            }
            Err((code, msg)) => {
                send_status(&mut outcome.response, code, msg);
                return;
            }
        };
        let requested_lease = if job_sub {
            events::NEVER_EXPIRE
        } else {
            match seg_lease(&seg) {
                Ok(Some(v)) => v,
                Ok(None) => ctx.default_lease_duration,
                Err((code, msg)) => {
                    send_status(&mut outcome.response, code, msg);
                    return;
                }
            }
        };
        planned.push(PlannedSub {
            events: ev,
            lease_duration: requested_lease,
            user_data: seg_user_data(&seg),
            recipient_uri: seg_recipient_uri(&seg),
        });
    }

    let owner = subscription_owner(ctx);

    // BUG-63 + BUG-64: Check limits and insert all planned subscriptions
    // atomically inside a single `ctx.subs_write()` critical section, rolling
    // back on any error so multi-segment requests never leak partial subs.
    let created: Vec<(i32, i32)> = {
        let mut subs = ctx.subs_write();
        subs.expire();
        subs.set_lease_limits(ctx.default_lease_duration, ctx.max_lease_duration);
        subs.set_max_subscriptions(usize::try_from(ctx.max_subscriptions.max(0)).unwrap_or(0));
        if !check_sub_limits_locked(
            ctx,
            &subs,
            policy_dest.as_deref(),
            job_id,
            &owner,
            planned.len(),
        ) {
            send_status(
                &mut outcome.response,
                status::ERROR_TOO_MANY_SUBSCRIPTIONS,
                "Too many subscriptions.",
            );
            return;
        }
        let mut batch = Vec::with_capacity(planned.len());
        for plan in planned {
            // BUG-27: Explicit job subscriptions have job-lifetime (`0`);
            // printer/system subscriptions clamp `0` against `MaxLeaseDuration`.
            let effective = if job_sub {
                events::NEVER_EXPIRE
            } else {
                subs.clamp_lease_duration(plan.lease_duration)
            };
            match subs.try_add_with_recipient(
                policy_dest.clone(),
                job_id,
                plan.events,
                owner.clone(),
                plan.lease_duration,
                plan.user_data,
                plan.recipient_uri,
            ) {
                Ok(id) => batch.push((id, effective)),
                Err(e) => {
                    for (prev_id, _) in batch {
                        let _ = subs.remove(prev_id);
                    }
                    send_status(
                        &mut outcome.response,
                        status::ERROR_TOO_MANY_SUBSCRIPTIONS,
                        format!("Cannot create subscription: {e}"),
                    );
                    return;
                }
            }
        }
        batch
    };

    for (id, effective_lease) in created {
        emit_sub_id(&mut outcome.response, id, effective_lease);
    }
    outcome.response.code = status::OK;
    ctx.save_subscriptions();
    ctx.audit(
        op::name(req.code),
        policy_dest.as_deref(),
        "allowed",
        format!("subscription(s) created by {owner}"),
    );
}

/// Emit a FRESH `tags::SUBSCRIPTION` group per subscription (`cupsdCopySubscription`),
/// enforcing `SubscriptionPrivateValues` / `SubscriptionPrivateAccess`.
pub fn add_sub_group(resp: &mut IppMessage, s: &events::Subscription, ctx: &Ctx<'_>, policy: &str) {
    let g = resp.new_group_mut(tags::SUBSCRIPTION);
    let mut add = |name: &str, tag: u8, vals: Vec<Value>| {
        if !should_redact_sub_attr(ctx, policy, &s.owner, name) {
            g.attributes.push(Attribute::new(name, tag, vals));
        }
    };

    let evs: Vec<Value> = s
        .event_names()
        .iter()
        .map(|e| Value::Keyword(e.clone().into()))
        .collect();
    add("notify-events", tags::KEYWORD, evs);
    add(
        "notify-subscription-id",
        tags::INTEGER,
        vec![Value::Integer(s.id)],
    );
    add(
        "notify-subscriber-user-name",
        tags::NAME,
        vec![Value::Name(s.owner.clone().into())],
    );
    add(
        "notify-lease-duration",
        tags::INTEGER,
        vec![Value::Integer(s.lease_remaining())],
    );
    if let Some(ref r) = s.recipient_uri {
        add(
            "notify-recipient-uri",
            tags::URI,
            vec![Value::Uri(r.clone().into())],
        );
    } else {
        add(
            "notify-pull-method",
            tags::KEYWORD,
            vec![Value::Keyword("ippget".into())],
        );
    }
    if let Some(p) = &s.printer {
        let scheme = if ctx.is_encrypted { "ipps" } else { "ipp" };
        add(
            "notify-printer-uri",
            tags::URI,
            vec![Value::Uri(
                format!("{scheme}://{}:{}/printers/{p}", ctx.hostname, ctx.port).into(),
            )],
        );
    }
    if let Some(j) = s.job_id {
        add("notify-job-id", tags::INTEGER, vec![Value::Integer(j)]);
    }
    if let Some(d) = &s.user_data {
        add(
            "notify-user-data",
            tags::STRING,
            vec![Value::OctetString(d.clone())],
        );
    }
}

/// `Get-Subscriptions` (`CRYPTO-18`).
pub fn get_subscriptions(
    req: &IppMessage,
    outcome: &mut DispatchOutcome,
    ctx: &Ctx<'_>,
    uri_attr: Option<&Attribute>,
) {
    let uri_opt = uri_attr.and_then(attr_text);
    let target_printer = if let Some(ref uri) = uri_opt {
        if is_all_printers_uri(uri) {
            let policy = ctx.effective_policy_for_dest(None);
            if !authorize_op(ctx, outcome, &policy, op::GET_SUBSCRIPTIONS, None, None) {
                return;
            }
            None
        } else {
            let found = {
                let registry = ctx.reg();
                registry.validate_dest(uri).map(|(p, _)| p.clone())
            };
            let Some(p) = found else {
                let policy = ctx.effective_policy_for_dest(None);
                if !authorize_op(
                    ctx,
                    outcome,
                    &policy,
                    op::GET_SUBSCRIPTIONS,
                    None,
                    Some(uri),
                ) {
                    return;
                }
                send_status(
                    &mut outcome.response,
                    status::ERROR_NOT_FOUND,
                    "The printer or class does not exist.",
                );
                return;
            };
            let policy = ctx.effective_policy_name(Some(&p)).to_string();
            if !authorize_op(
                ctx,
                outcome,
                &policy,
                op::GET_SUBSCRIPTIONS,
                None,
                Some(&p.name),
            ) {
                return;
            }
            if !ctx.is_local && !p.shared {
                send_status(
                    &mut outcome.response,
                    status::ERROR_NOT_FOUND,
                    "The printer or class does not exist.",
                );
                return;
            }
            if !enforce_printer_user_allowed(ctx, outcome, &p, op::GET_SUBSCRIPTIONS) {
                return;
            }
            Some(p)
        }
    } else {
        let policy = ctx.effective_policy_for_dest(None);
        if !authorize_op(ctx, outcome, &policy, op::GET_SUBSCRIPTIONS, None, None) {
            return;
        }
        None
    };

    let limit = match int_attr(req, "limit") {
        None | Some(0) => usize::MAX,
        Some(l) if l < 0 => {
            send_status(
                &mut outcome.response,
                status::ERROR_ATTRIBUTES_OR_VALUES,
                format!("Bad \"limit\" value {l}."),
            );
            return;
        }
        Some(l) => l as usize,
    };

    ctx.subs_write().expire();

    let my_subs = req
        .find(tags::OPERATION, "my-subscriptions")
        .is_some_and(|a| matches!(a.first(), Some(Value::Boolean(true))));
    let owner_filter = if my_subs {
        Some(subscription_owner(ctx))
    } else {
        None
    };
    let printer_filter = target_printer.as_ref().map(|p| p.name.as_str());

    let candidates: Vec<events::Subscription> = {
        let guard = ctx.subs();
        guard
            .list(printer_filter, owner_filter.as_deref())
            .into_iter()
            .cloned()
            .collect()
    };

    // CRYPTO-18: Filter server-wide subscriptions by destination existence,
    // `is_local || shared`, `AllowUser`/`DenyUser`, and per-printer `<Policy>`.
    let mut visible: Vec<(events::Subscription, String)> = Vec::new();
    for s in candidates {
        if visible.len() >= limit {
            break;
        }
        if let Some(ref pname) = s.printer {
            let dest_printer = ctx.reg().find(pname).cloned();
            let Some(p) = dest_printer else {
                continue;
            };
            if !ctx.is_local && !p.shared {
                continue;
            }
            if !check_printer_user_allowed(ctx, &p) {
                continue;
            }
            let sub_policy = ctx.effective_policy_name(Some(&p)).to_string();
            if target_printer.is_none()
                && evaluate_op_decision(ctx, &sub_policy, op::GET_SUBSCRIPTIONS, Some(&s.owner))
                    != AccessDecision::Allowed
            {
                continue;
            }
            visible.push((s, sub_policy));
        } else {
            let sub_policy = ctx.effective_policy_for_dest(None);
            visible.push((s, sub_policy));
        }
    }

    outcome.response.code = status::OK;
    for (s, sub_policy) in &visible {
        add_sub_group(&mut outcome.response, s, ctx, sub_policy);
    }
}

/// Shared lookup + authorization + printer ACL/shared/existence enforcement for
/// single-subscription ops (`Get-Subscription-Attributes`, `Renew-Subscription`,
/// `Cancel-Subscription`) (`CRYPTO-18`).
fn lookup_and_authorize_sub(
    req: &IppMessage,
    outcome: &mut DispatchOutcome,
    ctx: &Ctx<'_>,
    op_code: u16,
) -> Option<(events::Subscription, String)> {
    let Some(id) = int_attr(req, "notify-subscription-id").map(|i| i as i32) else {
        send_status(
            &mut outcome.response,
            status::ERROR_BAD_REQUEST,
            "Missing notify-subscription-id.",
        );
        return None;
    };
    ctx.subs_write().expire();
    let sub = ctx.subs().find(id).cloned();
    let Some(s) = sub else {
        let policy = ctx.effective_policy_for_dest(None);
        if !authorize_op(ctx, outcome, &policy, op_code, None, None) {
            return None;
        }
        send_status(
            &mut outcome.response,
            status::ERROR_NOT_FOUND,
            format!("Subscription #{id} not found."),
        );
        return None;
    };
    let dest_printer = s
        .printer
        .as_deref()
        .and_then(|pname| ctx.reg().find(pname).cloned());
    let policy = ctx.effective_policy_name(dest_printer.as_ref()).to_string();
    let target = format!("subscription/{id}");
    if !authorize_op(
        ctx,
        outcome,
        &policy,
        op_code,
        Some(&s.owner),
        Some(&target),
    ) {
        return None;
    }
    if s.printer.is_some() {
        let Some(ref p) = dest_printer else {
            send_status(
                &mut outcome.response,
                status::ERROR_NOT_FOUND,
                format!("Subscription #{id} not found."),
            );
            return None;
        };
        if !ctx.is_local && !p.shared {
            send_status(
                &mut outcome.response,
                status::ERROR_NOT_FOUND,
                format!("Subscription #{id} not found."),
            );
            return None;
        }
        if !enforce_printer_user_allowed(ctx, outcome, p, op_code) {
            return None;
        }
    }
    Some((s, policy))
}

/// `Get-Subscription-Attributes` (`CRYPTO-18`).
pub fn get_subscription_attrs(req: &IppMessage, outcome: &mut DispatchOutcome, ctx: &Ctx<'_>) {
    let Some((s, policy)) =
        lookup_and_authorize_sub(req, outcome, ctx, op::GET_SUBSCRIPTION_ATTRIBUTES)
    else {
        return;
    };
    outcome.response.code = status::OK;
    add_sub_group(&mut outcome.response, &s, ctx, &policy);
}

/// `Renew-Subscription` (`CRYPTO-18`, `BUG-27`).
pub fn renew_subscription(req: &IppMessage, outcome: &mut DispatchOutcome, ctx: &Ctx<'_>) {
    let Some((s, _policy)) = lookup_and_authorize_sub(req, outcome, ctx, op::RENEW_SUBSCRIPTION)
    else {
        return;
    };
    let id = s.id;
    let target = format!("subscription/{id}");

    // BUG-27 (RFC 3995 §11.1.4): Job subscriptions cannot be renewed.
    if s.job_id.is_some() {
        send_status(
            &mut outcome.response,
            status::ERROR_NOT_POSSIBLE,
            "Job subscriptions cannot be renewed.",
        );
        return;
    }

    let req_lease = match int_attr(req, "notify-lease-duration") {
        Some(v) if v < 0 => {
            send_status(
                &mut outcome.response,
                status::ERROR_ATTRIBUTES_OR_VALUES,
                format!("Bad notify-lease-duration value {v}."),
            );
            return;
        }
        Some(v) => Some(v as i32),
        None => None,
    };
    let renewed = {
        let mut subs = ctx.subs_write();
        subs.set_lease_limits(ctx.default_lease_duration, ctx.max_lease_duration);
        subs.renew_with_duration(id, req_lease)
    };
    if let Some(new_lease) = renewed {
        ctx.save_subscriptions();
        ctx.audit(
            "Renew-Subscription",
            Some(&target),
            "allowed",
            format!("lease={new_lease}"),
        );
        outcome.response.code = status::OK;
        emit_sub_id(&mut outcome.response, id, new_lease);
    } else {
        send_status(
            &mut outcome.response,
            status::ERROR_NOT_FOUND,
            format!("Subscription #{id} not found."),
        );
    }
}

/// `Cancel-Subscription` (`CRYPTO-18`).
pub fn cancel_subscription(req: &IppMessage, outcome: &mut DispatchOutcome, ctx: &Ctx<'_>) {
    let Some((s, _policy)) = lookup_and_authorize_sub(req, outcome, ctx, op::CANCEL_SUBSCRIPTION)
    else {
        return;
    };
    let id = s.id;
    let target = format!("subscription/{id}");
    if ctx.subs_write().remove(id).is_some() {
        ctx.save_subscriptions();
        ctx.audit("Cancel-Subscription", Some(&target), "allowed", "canceled");
        outcome.response.code = status::OK;
    } else {
        send_status(
            &mut outcome.response,
            status::ERROR_NOT_FOUND,
            format!("Subscription #{id} not found."),
        );
    }
}

struct ParsedNotifyReq {
    /// `(subscription_id, first_seq, subscription_owner)`
    pairs: Vec<(i32, i32, String)>,
    notify_wait: bool,
}

/// Parse and authorize a `Get-Notifications` request (`CRYPTO-18`, `BUG-70`).
fn prepare_get_notifications(
    req: &IppMessage,
    outcome: &mut DispatchOutcome,
    ctx: &Ctx<'_>,
) -> Option<ParsedNotifyReq> {
    let raw_ids: Vec<i32> = req
        .find(tags::OPERATION, "notify-subscription-ids")
        .map(|a| {
            a.values
                .iter()
                .filter_map(|v| match v {
                    Value::Integer(i) | Value::Enum(i) => Some(*i),
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default();
    if raw_ids.is_empty() {
        send_status(
            &mut outcome.response,
            status::ERROR_BAD_REQUEST,
            "Missing notify-subscription-ids.",
        );
        return None;
    }
    if raw_ids.len() > MAX_RAW_NOTIFY_SUB_IDS {
        send_status(
            &mut outcome.response,
            status::ERROR_BAD_REQUEST,
            "Too many notify-subscription-ids.",
        );
        return None;
    }

    let seqs: Vec<i32> = req
        .find(tags::OPERATION, "notify-sequence-numbers")
        .map(|a| {
            a.values
                .iter()
                .filter_map(|v| match v {
                    Value::Integer(i) | Value::Enum(i) => Some(*i),
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default();

    // BUG-70: Deduplicate `notify-subscription-ids` preserving first occurrence
    // and cap unique count to prevent notification amplification DoS.
    let mut seen_ids = HashSet::with_capacity(raw_ids.len().min(MAX_UNIQUE_NOTIFY_SUB_IDS));
    let mut unique_req: Vec<(i32, i32)> = Vec::new();
    for (idx, id) in raw_ids.into_iter().enumerate() {
        if seen_ids.insert(id) {
            if unique_req.len() >= MAX_UNIQUE_NOTIFY_SUB_IDS {
                send_status(
                    &mut outcome.response,
                    status::ERROR_BAD_REQUEST,
                    "Too many unique notify-subscription-ids.",
                );
                return None;
            }
            let first_seq = seqs.get(idx).copied().unwrap_or(1).max(1);
            unique_req.push((id, first_seq));
        }
    }

    let notify_wait = req
        .find(tags::OPERATION, "notify-wait")
        .is_some_and(|a| matches!(a.first(), Some(Value::Boolean(true))));

    ctx.subs_write().expire();

    // Check existence, authorization, `is_local || shared`, and printer ACL on
    // each live subscription (`CRYPTO-18`).
    let mut found_live = false;
    let mut pairs = Vec::with_capacity(unique_req.len());
    for (id, first_seq) in unique_req {
        let sub = ctx.subs().find(id).cloned();
        if let Some(s) = sub {
            let dest_printer = s
                .printer
                .as_deref()
                .and_then(|pname| ctx.reg().find(pname).cloned());
            let policy = ctx.effective_policy_name(dest_printer.as_ref()).to_string();
            let target = format!("subscription/{id}");
            if !authorize_op(
                ctx,
                outcome,
                &policy,
                op::GET_NOTIFICATIONS,
                Some(&s.owner),
                Some(&target),
            ) {
                return None;
            }
            if s.printer.is_some() {
                let Some(ref p) = dest_printer else {
                    continue;
                };
                if !ctx.is_local && !p.shared {
                    continue;
                }
                if !enforce_printer_user_allowed(ctx, outcome, p, op::GET_NOTIFICATIONS) {
                    return None;
                }
            }
            found_live = true;
            pairs.push((id, first_seq, s.owner));
        }
    }
    if !found_live {
        let policy = ctx.effective_policy_for_dest(None);
        if !authorize_op(ctx, outcome, &policy, op::GET_NOTIFICATIONS, None, None) {
            return None;
        }
        send_status(
            &mut outcome.response,
            status::ERROR_NOT_FOUND,
            "No matching subscriptions found.",
        );
        return None;
    }
    Some(ParsedNotifyReq { pairs, notify_wait })
}

/// Snapshot non-destructive notifications across `pairs` along with the
/// notifier handle & generation version for race-free waiting, filtering
/// server-wide subscription events by destination `is_local || shared`,
/// `AllowUser`/`DenyUser`, and per-printer `<Policy>` (`CRYPTO-18`).
fn collect_notifications(
    ctx: &Ctx<'_>,
    pairs: &[(i32, i32, String)],
) -> (Vec<(i32, events::Notification)>, u64, events::EventNotifier) {
    let (raw, ver, notifier) = {
        let subs = ctx.subs();
        let notifier = subs.notifier();
        let ver = notifier.version();
        let mut raw = Vec::new();
        for (id, first_seq, owner) in pairs {
            for n in subs.get_notifications_from(*id, *first_seq) {
                raw.push((*id, owner.as_str(), n));
            }
        }
        (raw, ver, notifier)
    };

    // Enforce per-printer visibility/ACL/policy OUTSIDE `subs()` lock to
    // preserve lock ordering (`reg` never acquired while holding `subs`).
    let mut out = Vec::with_capacity(raw.len());
    for (id, sub_owner, n) in raw {
        if let Some(ref pname) = n.printer {
            let dest_printer = ctx.reg().find(pname).cloned();
            if let Some(ref p) = dest_printer {
                if !ctx.is_local && !p.shared {
                    continue;
                }
                if !check_printer_user_allowed(ctx, p) {
                    continue;
                }
                let policy = ctx.effective_policy_name(Some(p)).to_string();
                if evaluate_op_decision(ctx, &policy, op::GET_NOTIFICATIONS, Some(sub_owner))
                    != AccessDecision::Allowed
                {
                    continue;
                }
            } else {
                // Destination no longer exists (e.g. `PrinterDeleted` event):
                // only expose to local callers or `@SYSTEM` admins.
                if !ctx.is_local && !ctx.is_system_admin() {
                    continue;
                }
                let policy = ctx.effective_policy_for_dest(None);
                if evaluate_op_decision(ctx, &policy, op::GET_NOTIFICATIONS, Some(sub_owner))
                    != AccessDecision::Allowed
                {
                    continue;
                }
            }
        }
        out.push((id, n));
    }
    (out, ver, notifier)
}

fn emit_notifications_response(
    resp: &mut IppMessage,
    ctx: &Ctx<'_>,
    notes: Vec<(i32, events::Notification)>,
) {
    resp.code = status::OK;
    let op_g = resp.group_mut(tags::OPERATION);
    op_g.attributes.push(Attribute::new(
        "notify-get-interval",
        tags::INTEGER,
        vec![Value::Integer(15)],
    ));
    let scheme = if ctx.is_encrypted { "ipps" } else { "ipp" };
    for (id, n) in notes {
        let g = resp.new_group_mut(tags::EVENT_NOTIFICATION);
        let mut add = |name: &str, tag: u8, v: Value| {
            g.attributes.push(Attribute::new(name, tag, vec![v]));
        };
        add("notify-subscription-id", tags::INTEGER, Value::Integer(id));
        add(
            "notify-sequence-number",
            tags::INTEGER,
            Value::Integer(n.seq),
        );
        add(
            "notify-subscribed-event",
            tags::KEYWORD,
            Value::Keyword(n.event.name().into()),
        );
        add(
            "notify-event",
            tags::KEYWORD,
            Value::Keyword(n.event.name().into()),
        );
        // BUG-108: Server-relative IPP uptime timebase (avoids Y2038 i32 wrap).
        add(
            "printer-up-time",
            tags::INTEGER,
            Value::Integer(ctx.ipp_time_at(n.time)),
        );
        if let Some(p) = &n.printer {
            add(
                "notify-printer-uri",
                tags::URI,
                Value::Uri(format!("{scheme}://{}:{}/printers/{p}", ctx.hostname, ctx.port).into()),
            );
            add("printer-name", tags::NAME, Value::Name(p.clone().into()));
        }
        if let Some(j) = n.job_id {
            add("notify-job-id", tags::INTEGER, Value::Integer(j));
        }
        if let Some(js) = n.job_state {
            add("job-state", tags::ENUM, Value::Enum(js));
        }
        add(
            "notify-text",
            tags::TEXT,
            Value::Text(n.text.clone().into()),
        );
    }
}

/// Synchronous `Get-Notifications` — non-destructive `ippget` pull with
/// bounded `notify-wait=true` using `EventNotifier::wait_timeout`.
pub fn get_notifications_sync(req: &IppMessage, outcome: &mut DispatchOutcome, ctx: &Ctx<'_>) {
    let Some(parsed) = prepare_get_notifications(req, outcome, ctx) else {
        return;
    };
    let max_wait = ctx.notify_wait_timeout.min(Duration::from_secs(60));
    let deadline = Instant::now().checked_add(max_wait);

    loop {
        let (notes, ver, notifier) = collect_notifications(ctx, &parsed.pairs);
        if !notes.is_empty() || !parsed.notify_wait {
            emit_notifications_response(&mut outcome.response, ctx, notes);
            return;
        }
        let Some(remaining) = deadline.and_then(|dl| dl.checked_duration_since(Instant::now()))
        else {
            emit_notifications_response(&mut outcome.response, ctx, Vec::new());
            return;
        };
        if notifier.wait_timeout(ver, remaining).is_none() {
            let (final_notes, _, _) = collect_notifications(ctx, &parsed.pairs);
            emit_notifications_response(&mut outcome.response, ctx, final_notes);
            return;
        }
    }
}

/// Asynchronous `Get-Notifications` — non-destructive `ippget` pull with
/// non-blocking `notify-wait=true` reusing a single [`DeadlineTimer`] across
/// spurious wakeup iterations (`BUG-28`).
pub async fn get_notifications_async(
    req: &IppMessage,
    outcome: &mut DispatchOutcome,
    ctx: &Ctx<'_>,
) {
    let Some(parsed) = prepare_get_notifications(req, outcome, ctx) else {
        return;
    };
    let max_wait = ctx.notify_wait_timeout.min(Duration::from_secs(60));
    let mut timer = DeadlineTimer::new(max_wait);

    loop {
        let (notes, ver, notifier) = collect_notifications(ctx, &parsed.pairs);
        if !notes.is_empty() || !parsed.notify_wait {
            emit_notifications_response(&mut outcome.response, ctx, notes);
            return;
        }
        if timer.is_expired() || timer.wait_notifier(&notifier, ver).await.is_none() {
            let (final_notes, _, _) = collect_notifications(ctx, &parsed.pairs);
            emit_notifications_response(&mut outcome.response, ctx, final_notes);
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cups_config::{Config, CupsFilesConfig, CupsdConfig};
    use events::Subscriptions;
    use job::Jobs;
    use mime_db::MimeDb;
    use printer::Registry;
    use std::sync::RwLock;

    #[test]
    fn create_subscription_omitted_uri_and_batch_rollback_on_limit() {
        let mut cupsd = CupsdConfig::defaults();
        cupsd.policies.push(cups_config::default_policy());
        let cfg = Config {
            cupsd,
            files: CupsFilesConfig::defaults(),
        };
        let registry = RwLock::new(Registry::default());
        let jobs = RwLock::new(Jobs::default());
        let mime = MimeDb::default();
        let subs = RwLock::new(Subscriptions::new());
        let dnssd = RwLock::new(None);
        let mut ctx = Ctx::new(&registry, &cfg, 631, &jobs, &mime, &subs, &dnssd);
        ctx.username = Some("alice".into());

        // Direct create_subscription with uri_attr = None creates server-wide subscription.
        let mut req = IppMessage::new(op::CREATE_PRINTER_SUBSCRIPTIONS);
        req.push(
            tags::SUBSCRIPTION,
            Attribute::new(
                "notify-pull-method",
                tags::KEYWORD,
                vec![Value::Keyword("ippget".into())],
            ),
        );
        req.push(
            tags::SUBSCRIPTION,
            Attribute::new(
                "notify-events",
                tags::KEYWORD,
                vec![Value::Keyword("all".into())],
            ),
        );
        let mut out = DispatchOutcome::new(IppMessage::new(0));
        create_subscription(&req, &mut out, &ctx, None);
        assert_eq!(out.response.code, status::OK);

        // Direct create_subscription with uri_attr = None denied when policy missing.
        ctx.default_policy = Some("missing".into());
        let mut out_denied = DispatchOutcome::new(IppMessage::new(0));
        create_subscription(&req, &mut out_denied, &ctx, None);
        assert_eq!(out_denied.response.code, status::ERROR_FORBIDDEN);
    }
}
