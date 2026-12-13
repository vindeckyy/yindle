//! Administrative printer/class operations, device discovery, and PPD
//! catalog/fetch operations.

#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_possible_wrap,
    clippy::too_many_lines
)]

use ipp_codec::{ops::op, ops::status, tags, Attribute, IppMessage, Value};
use job::JobState;
use printer::{pstate, Printer};
use std::fmt::Write as _;
use std::io::{Read, Seek, SeekFrom};
use std::time::Duration;

use crate::async_exec::{run_helper_async, run_helper_sync, HelperOutput, HelperSpec};
use crate::common::send_status;
use crate::ctx::{Ctx, DispatchOutcome, DocumentInput};
use crate::dispatch::{attr_int, attr_text, dest_name, int_attr};
use crate::ppd::{
    atomic_write_ppd, file_ppd_queue_candidate, patch_ppd_cups_attrs, read_file_nofollow_bounded,
    resolve_safe_file_ppd, validate_driverd_ppd_name, validate_ppd_bytes, PpdLookupError,
    MAX_PPD_BYTES,
};
use crate::security::{authorize_op, enforce_printer_user_allowed, validate_device_uri_for_ctx};

/// Maximum stdout accepted from `cups-deviced` / `cups-driverd` (16 MiB).
const MAX_HELPER_STDOUT: usize = 16 * 1024 * 1024;

/// Attributes settable via RFC 3380 `Set-Printer-Attributes` (`BUG-32`),
/// matching `printer-settable-attributes-supported` in [`crate::common`].
const PRINTER_SETTABLE_ATTRS: &[&str] = &[
    "printer-geo-location",
    "printer-info",
    "printer-location",
    "printer-organization",
    "printer-organizational-unit",
];

/// Standard operation attributes allowed in the `OPERATION` group of
/// `Set-Printer-Attributes` without being flagged as not-settable.
const SET_PRINTER_OP_ATTRS: &[&str] = &[
    "attributes-charset",
    "attributes-natural-language",
    "printer-uri",
    "requesting-user-name",
    "document-format",
];

/// Extract, validate, and authorize a queue name from `printer-uri`.
fn prepare_admin_dest(
    outcome: &mut DispatchOutcome,
    ctx: &Ctx<'_>,
    uri_attr: Option<&Attribute>,
    expect_class: Option<bool>,
    op_code: u16,
) -> Option<String> {
    let Some(uri) = uri_attr.and_then(attr_text) else {
        send_status(
            &mut outcome.response,
            status::ERROR_BAD_REQUEST,
            "Missing \"printer-uri\" attribute.",
        );
        return None;
    };
    let name = match expect_class {
        Some(true) => uri
            .rsplit_once("/classes/")
            .or_else(|| uri.rsplit_once("/printers/"))
            .map(|(_, tail)| tail),
        Some(false) => uri.rsplit_once("/printers/").map(|(_, tail)| tail),
        None => uri
            .rsplit_once("/printers/")
            .or_else(|| uri.rsplit_once("/classes/"))
            .map(|(_, tail)| tail),
    };
    let Some(name) = name else {
        send_status(
            &mut outcome.response,
            status::ERROR_BAD_REQUEST,
            "Bad printer-uri.",
        );
        return None;
    };
    if printer::validate_printer_name(name).is_err() {
        send_status(
            &mut outcome.response,
            status::ERROR_BAD_REQUEST,
            "Bad printer-name.",
        );
        return None;
    }
    let policy = ctx.effective_policy_for_dest(Some(name));
    if !authorize_op(ctx, outcome, &policy, op_code, None, Some(name)) {
        return None;
    }
    Some(name.to_string())
}

/// Collect `cups*` attribute patches from PRINTER and OPERATION groups.
fn collect_cups_patches(req: &IppMessage) -> Vec<(String, String)> {
    let mut patches = Vec::new();
    for g in &req.groups {
        if g.tag != tags::PRINTER && g.tag != tags::OPERATION {
            continue;
        }
        for a in &g.attributes {
            let name = a.name.as_str();
            if !name.starts_with("cups") {
                continue;
            }
            let val = match a.values.first() {
                Some(Value::Boolean(b)) => b.to_string(),
                Some(Value::Keyword(s) | Value::Text(s) | Value::Name(s)) => {
                    s.as_str().into_owned()
                }
                Some(Value::Integer(i) | Value::Enum(i)) => i.to_string(),
                _ => continue,
            };
            patches.push((name.into_owned(), val));
        }
    }
    patches
}

/// Apply common printer/class metadata attributes (`info`, `location`, quotas,
/// `AllowUser`/`DenyUser`, policies, banners, shared/accepting/state).
fn apply_common_dest_attrs(
    p: &mut Printer,
    req: &IppMessage,
    ctx: &Ctx<'_>,
) -> Result<(), (u16, String)> {
    for g in &req.groups {
        if g.tag != tags::PRINTER && g.tag != tags::OPERATION {
            continue;
        }
        for a in &g.attributes {
            match a.name.as_str().as_ref() {
                "printer-info" => {
                    if let Some(v) = attr_text(a) {
                        p.info = Some(v);
                    }
                }
                "printer-location" => {
                    if let Some(v) = attr_text(a) {
                        p.location = Some(v);
                    }
                }
                "printer-geo-location" => {
                    if let Some(v) = attr_text(a) {
                        p.geo_location = Some(v);
                    }
                }
                "printer-make-and-model" => {
                    if let Some(v) = attr_text(a) {
                        p.make_model = Some(v);
                    }
                }
                "printer-organization" => {
                    if let Some(v) = attr_text(a) {
                        p.organization = Some(v);
                    }
                }
                "printer-organizational-unit" => {
                    if let Some(v) = attr_text(a) {
                        p.organizational_unit = Some(v);
                    }
                }
                "printer-is-accepting-jobs" => {
                    if let Some(Value::Boolean(b)) = a.values.first() {
                        p.accepting = *b;
                    }
                }
                "printer-is-shared" => {
                    if let Some(Value::Boolean(b)) = a.values.first() {
                        p.shared = *b;
                    }
                }
                "printer-is-temporary" => {
                    if let Some(Value::Boolean(b)) = a.values.first() {
                        p.temporary = *b;
                    }
                }
                "printer-state" => {
                    let Some(v) = attr_int(a) else {
                        return Err((
                            status::ERROR_ATTRIBUTES_OR_VALUES,
                            "Bad printer-state value.".into(),
                        ));
                    };
                    if matches!(v, 3..=5) {
                        p.state = v as i32;
                        p.state_time = printer::now();
                    } else {
                        return Err((
                            status::ERROR_ATTRIBUTES_OR_VALUES,
                            format!("Bad printer-state value {v}."),
                        ));
                    }
                }
                "printer-op-policy" => {
                    let Some(v) = attr_text(a) else {
                        return Err((
                            status::ERROR_ATTRIBUTES_OR_VALUES,
                            "Bad printer-op-policy value.".into(),
                        ));
                    };
                    // Validate `printer-op-policy` against defined `<Policy>`
                    // blocks so unknown names never silently fall back (`BUG-32`).
                    let resolved = ctx
                        .policy_defs
                        .iter()
                        .find(|pol| pol.name.eq_ignore_ascii_case(&v))
                        .map(|pol| pol.name.clone())
                        .or_else(|| {
                            ctx.policy_defs
                                .is_empty()
                                .then(|| {
                                    ctx.policies
                                        .iter()
                                        .find(|pol| pol.eq_ignore_ascii_case(&v))
                                        .cloned()
                                })
                                .flatten()
                        });
                    let Some(canonical) = resolved else {
                        return Err((
                            status::ERROR_ATTRIBUTES_OR_VALUES,
                            format!("Unknown printer-op-policy \"{v}\"."),
                        ));
                    };
                    p.op_policy = Some(canonical);
                }
                "printer-error-policy" => {
                    let Some(v) = attr_text(a) else {
                        return Err((
                            status::ERROR_ATTRIBUTES_OR_VALUES,
                            "Bad printer-error-policy value.".into(),
                        ));
                    };
                    // Validate `printer-error-policy` against advertised
                    // `printer-error-policy-supported` values (`BUG-32`).
                    let valid = if p.is_class() {
                        v == "retry-current-job"
                    } else {
                        matches!(
                            v.as_str(),
                            "abort-job" | "retry-current-job" | "retry-job" | "stop-printer"
                        )
                    };
                    if !valid {
                        return Err((
                            status::ERROR_ATTRIBUTES_OR_VALUES,
                            format!("Unsupported printer-error-policy \"{v}\"."),
                        ));
                    }
                    p.error_policy = Some(v);
                }
                "job-quota-period" => {
                    if let Some(v) = attr_int(a) {
                        p.quota_period = v.max(0) as i32;
                    }
                }
                "job-k-limit" => {
                    if let Some(v) = attr_int(a) {
                        p.k_limit = v.max(0) as i32;
                    }
                }
                "job-page-limit" => {
                    if let Some(v) = attr_int(a) {
                        p.page_limit = v.max(0) as i32;
                    }
                }
                "requesting-user-name-allowed" => {
                    let users: Vec<String> = a
                        .values
                        .iter()
                        .filter_map(|v| match v {
                            Value::Name(t) | Value::Text(t) | Value::Keyword(t) => {
                                Some(t.as_str().into_owned())
                            }
                            _ => None,
                        })
                        .collect();
                    if users.is_empty()
                        || (users.len() == 1
                            && (users[0].eq_ignore_ascii_case("all")
                                || users[0].eq_ignore_ascii_case("@all")))
                    {
                        p.users.clear();
                        p.deny_users = false;
                    } else {
                        p.users = users;
                        p.deny_users = false;
                    }
                }
                "requesting-user-name-denied" => {
                    let users: Vec<String> = a
                        .values
                        .iter()
                        .filter_map(|v| match v {
                            Value::Name(t) | Value::Text(t) | Value::Keyword(t) => {
                                Some(t.as_str().into_owned())
                            }
                            _ => None,
                        })
                        .collect();
                    if users.is_empty()
                        || (users.len() == 1 && users[0].eq_ignore_ascii_case("none"))
                    {
                        p.users.clear();
                        p.deny_users = false;
                    } else {
                        p.users = users;
                        p.deny_users = true;
                    }
                }
                "job-sheets-default" => {
                    let sheets: Vec<String> = a
                        .values
                        .iter()
                        .filter_map(|v| match v {
                            Value::Name(t) | Value::Keyword(t) => Some(t.as_str().into_owned()),
                            _ => None,
                        })
                        .collect();
                    if let Some(first) = sheets.first() {
                        let second = sheets.get(1).unwrap_or(first);
                        p.job_sheets = (first.clone(), second.clone());
                    }
                }
                "auth-info-required" => {
                    p.auth_info_required = a
                        .values
                        .iter()
                        .filter_map(|v| match v {
                            Value::Keyword(t) | Value::Name(t) => Some(t.as_str().into_owned()),
                            _ => None,
                        })
                        .collect();
                }
                _ => {}
            }
        }
    }
    p.config_time = printer::now();
    Ok(())
}

/// Validated PPD bytes and `cups*` attribute patches ready to be committed
/// atomically while holding the registry write lock (`BUG-69`).
struct PreparedPpd {
    raw_ppd: Option<Vec<u8>>,
    patches: Vec<(String, String)>,
}

/// Read an uploaded PPD payload from [`DocumentInput`] bounded by `max_bytes`
/// (`BUG-22`).
fn read_doc_input_bounded(
    doc: DocumentInput<'_>,
    max_bytes: usize,
) -> Result<Option<Vec<u8>>, (u16, String)> {
    if doc.is_empty() {
        return Ok(None);
    }
    if doc.len() > max_bytes as u64 {
        return Err((
            status::ERROR_BAD_REQUEST,
            format!("PPD exceeds maximum size of {max_bytes} bytes."),
        ));
    }
    match doc {
        DocumentInput::Bytes(b) => Ok(Some(b.to_vec())),
        DocumentInput::File {
            mut file,
            offset,
            len,
        } => {
            file.seek(SeekFrom::Start(offset)).map_err(|e| {
                (
                    status::ERROR_INTERNAL,
                    format!("Failed to seek uploaded PPD: {e}"),
                )
            })?;
            let cap = usize::try_from(len).unwrap_or(max_bytes).min(max_bytes);
            let mut buf = Vec::with_capacity(cap);
            file.take(len).read_to_end(&mut buf).map_err(|e| {
                (
                    status::ERROR_INTERNAL,
                    format!("Failed to read uploaded PPD: {e}"),
                )
            })?;
            if buf.len() > max_bytes {
                return Err((
                    status::ERROR_BAD_REQUEST,
                    format!("PPD exceeds maximum size of {max_bytes} bytes."),
                ));
            }
            Ok(Some(buf))
        }
    }
}

/// Validate `cups*` patches and uploaded PPD bytes, returning either an
/// already-ready `PreparedPpd` or the validated `ppd-name` to fetch via
/// `cups-driverd cat` (`BUG-69`).
enum PpdPrepStage {
    Ready(PreparedPpd),
    FetchDriverd {
        ppd_name: String,
        patches: Vec<(String, String)>,
    },
}

fn prepare_ppd_stage(
    req: &IppMessage,
    doc: DocumentInput<'_>,
    ppd_name_opt: Option<&str>,
) -> Result<PpdPrepStage, (u16, String)> {
    let patches = collect_cups_patches(req);
    for (k, v) in &patches {
        crate::ppd::validate_cups_patch_attr(k, v).map_err(|e| (status::ERROR_BAD_REQUEST, e))?;
    }
    if let Some(bytes) = read_doc_input_bounded(doc, MAX_PPD_BYTES)? {
        validate_ppd_bytes(&bytes)
            .map_err(|e| (status::ERROR_BAD_REQUEST, format!("Invalid PPD: {e}")))?;
        return Ok(PpdPrepStage::Ready(PreparedPpd {
            raw_ppd: Some(bytes),
            patches,
        }));
    }
    if let Some(ppd_name) = ppd_name_opt {
        if !ppd_name.eq_ignore_ascii_case("raw") {
            return Ok(PpdPrepStage::FetchDriverd {
                ppd_name: ppd_name.to_string(),
                patches,
            });
        }
    }
    Ok(PpdPrepStage::Ready(PreparedPpd {
        raw_ppd: None,
        patches,
    }))
}

fn finish_fetched_ppd(
    ppd_name: &str,
    fetched: Option<Vec<u8>>,
    patches: Vec<(String, String)>,
) -> Result<PreparedPpd, (u16, String)> {
    let Some(bytes) = fetched else {
        return Err((
            status::ERROR_NOT_FOUND,
            format!("PPD \"{ppd_name}\" not found."),
        ));
    };
    validate_ppd_bytes(&bytes)
        .map_err(|e| (status::ERROR_BAD_REQUEST, format!("Invalid PPD: {e}")))?;
    Ok(PreparedPpd {
        raw_ppd: Some(bytes),
        patches,
    })
}

/// Write prepared PPD bytes and apply validated `cups*` patches atomically to
/// `{ServerRoot}/ppd/{name}.ppd`. Must be called ONLY after collision checks
/// under `reg_write()` so a failing request never clobbers another queue's PPD
/// (`BUG-69`).
fn commit_prepared_ppd(
    ctx: &Ctx<'_>,
    name: &str,
    prepared: PreparedPpd,
) -> Result<(), (u16, String)> {
    if let Some(bytes) = prepared.raw_ppd {
        if prepared.patches.is_empty() {
            atomic_write_ppd(&ctx.server_root, name, &bytes)
                .map_err(|e| (status::ERROR_INTERNAL, format!("Failed to save PPD: {e}")))?;
        } else {
            let text = String::from_utf8_lossy(&bytes);
            let updated_ppd = patch_ppd_cups_attrs(&text, &prepared.patches)
                .map_err(|e| (status::ERROR_BAD_REQUEST, e))?;
            atomic_write_ppd(&ctx.server_root, name, updated_ppd.as_bytes())
                .map_err(|e| (status::ERROR_INTERNAL, format!("Failed to save PPD: {e}")))?;
        }
        return Ok(());
    }
    if !prepared.patches.is_empty() {
        let ppd_path = ctx.server_root.join("ppd").join(format!("{name}.ppd"));
        if let Ok(raw) = read_file_nofollow_bounded(&ppd_path, MAX_PPD_BYTES) {
            let text = String::from_utf8_lossy(&raw);
            let updated_ppd = patch_ppd_cups_attrs(&text, &prepared.patches)
                .map_err(|e| (status::ERROR_BAD_REQUEST, e))?;
            atomic_write_ppd(&ctx.server_root, name, updated_ppd.as_bytes())
                .map_err(|e| (status::ERROR_INTERNAL, format!("Failed to update PPD: {e}")))?;
        }
    }
    Ok(())
}

struct PreparedAddModifyPrinter {
    name: String,
    explicit_device_uri: Option<String>,
    ppd_name: Option<String>,
    ppd_stage: PpdPrepStage,
}

fn prevalidate_add_modify_printer(
    req: &IppMessage,
    outcome: &mut DispatchOutcome,
    ctx: &Ctx<'_>,
    uri_attr: Option<&Attribute>,
    doc: DocumentInput<'_>,
) -> Option<PreparedAddModifyPrinter> {
    let name = prepare_admin_dest(
        outcome,
        ctx,
        uri_attr,
        Some(false),
        op::CUPS_ADD_MODIFY_PRINTER,
    )?;

    let pg = req.groups.iter().find(|g| g.tag == tags::PRINTER);
    let attr = |n: &str| -> Option<&Attribute> {
        pg.and_then(|g| g.find(n))
            .or_else(|| req.find(tags::OPERATION, n))
    };

    let explicit_device_uri = attr("device-uri").and_then(attr_text);
    if let Some(ref uri) = explicit_device_uri {
        if let Err((code, msg)) = validate_device_uri_for_ctx(uri, ctx) {
            send_status(&mut outcome.response, code, msg);
            return None;
        }
    }

    let ppd_name = attr("ppd-name").and_then(attr_text);
    if let Some(ref pn) = ppd_name {
        if let Err(e) = validate_driverd_ppd_name(pn) {
            send_status(&mut outcome.response, status::ERROR_BAD_REQUEST, e);
            return None;
        }
    }

    // Reject class name collisions and validate common attributes BEFORE
    // spawning `cups-driverd` or writing any PPD file to disk.
    if ctx.reg().printers.get(&name).is_some_and(Printer::is_class) {
        send_status(
            &mut outcome.response,
            status::ERROR_NOT_POSSIBLE,
            "A class with that name already exists.",
        );
        return None;
    }
    {
        let Ok(mut scratch) = Printer::try_new(name.clone(), String::new()) else {
            send_status(
                &mut outcome.response,
                status::ERROR_INTERNAL,
                "Failed to initialize printer state.",
            );
            return None;
        };
        if let Err((code, msg)) = apply_common_dest_attrs(&mut scratch, req, ctx) {
            send_status(&mut outcome.response, code, msg);
            return None;
        }
    }

    let ppd_stage = match prepare_ppd_stage(req, doc, ppd_name.as_deref()) {
        Ok(stage) => stage,
        Err((code, msg)) => {
            send_status(&mut outcome.response, code, msg);
            return None;
        }
    };

    Some(PreparedAddModifyPrinter {
        name,
        explicit_device_uri,
        ppd_name,
        ppd_stage,
    })
}

fn commit_add_modify_printer(
    req: &IppMessage,
    outcome: &mut DispatchOutcome,
    ctx: &Ctx<'_>,
    name: &str,
    explicit_device_uri: Option<String>,
    ppd_name: Option<String>,
    prepared_ppd: PreparedPpd,
) {
    let mut registry = ctx.reg_write();
    if let Some(existing) = registry.printers.get(name) {
        if existing.is_class() {
            send_status(
                &mut outcome.response,
                status::ERROR_NOT_POSSIBLE,
                "A class with that name already exists.",
            );
            return;
        }
    }
    let exists = registry.printers.contains_key(name);
    let mut p = if let Some(existing) = registry.printers.get(name) {
        existing.clone()
    } else {
        let initial_uri = explicit_device_uri.clone().unwrap_or_default();
        let Ok(mut created) = Printer::try_new(name.to_string(), initial_uri) else {
            send_status(
                &mut outcome.response,
                status::ERROR_INTERNAL,
                "Failed to initialize printer state.",
            );
            return;
        };
        created.shared = ctx.default_shared;
        created.state = pstate::IDLE;
        created.accepting = true;
        created
    };

    if let Some(uri) = explicit_device_uri {
        p.set_device_uri(uri);
    }
    if let Err((code, msg)) = apply_common_dest_attrs(&mut p, req, ctx) {
        send_status(&mut outcome.response, code, msg);
        return;
    }
    if let Some(ppd) = ppd_name {
        p.options
            .retain(|(n, _)| !n.eq_ignore_ascii_case("ppd-name"));
        p.options.push(("ppd-name".into(), ppd));
    }

    // Write/patch PPD only after collision & attribute checks under `reg_write()`.
    if let Err((code, msg)) = commit_prepared_ppd(ctx, name, prepared_ppd) {
        send_status(&mut outcome.response, code, msg);
        return;
    }

    let shared = p.shared;
    if let Err(e) = registry.try_add(p.clone()) {
        send_status(
            &mut outcome.response,
            status::ERROR_INTERNAL,
            format!("Failed to register printer: {e}"),
        );
        return;
    }
    drop(registry);

    ctx.save_printers();
    ctx.event(
        if exists {
            events::Event::PrinterModified
        } else {
            events::Event::PrinterAdded
        },
        Some(name),
        None,
        format!(
            "Printer {name} {}.",
            if exists { "modified" } else { "added" }
        ),
    );
    ctx.audit(
        "CUPS-Add-Modify-Printer",
        Some(name),
        "allowed",
        if exists { "modified" } else { "added" },
    );
    if shared {
        ctx.dnssd_publish(&p);
    } else {
        ctx.dnssd_unpublish(name);
    }
    outcome.response.code = status::OK;
}

/// Sync `CUPS-Add-Modify-Printer` (0x4003).
pub fn add_modify_printer(
    req: &IppMessage,
    outcome: &mut DispatchOutcome,
    ctx: &Ctx<'_>,
    uri_attr: Option<&Attribute>,
    doc: DocumentInput<'_>,
) {
    let Some(prep) = prevalidate_add_modify_printer(req, outcome, ctx, uri_attr, doc) else {
        return;
    };
    let prepared_ppd = match prep.ppd_stage {
        PpdPrepStage::Ready(p) => p,
        PpdPrepStage::FetchDriverd { ppd_name, patches } => {
            let fetched = fetch_ppd_sync(ctx, &ppd_name);
            match finish_fetched_ppd(&ppd_name, fetched, patches) {
                Ok(p) => p,
                Err((code, msg)) => {
                    send_status(&mut outcome.response, code, msg);
                    return;
                }
            }
        }
    };
    commit_add_modify_printer(
        req,
        outcome,
        ctx,
        &prep.name,
        prep.explicit_device_uri,
        prep.ppd_name,
        prepared_ppd,
    );
}

/// Async `CUPS-Add-Modify-Printer` (0x4003) — runs `cups-driverd cat` without
/// blocking Tokio worker threads (`BUG-69`).
pub async fn add_modify_printer_async(
    req: &IppMessage,
    outcome: &mut DispatchOutcome,
    ctx: &Ctx<'_>,
    uri_attr: Option<&Attribute>,
    doc: DocumentInput<'_>,
) {
    let Some(prep) = prevalidate_add_modify_printer(req, outcome, ctx, uri_attr, doc) else {
        return;
    };
    let prepared_ppd = match prep.ppd_stage {
        PpdPrepStage::Ready(p) => p,
        PpdPrepStage::FetchDriverd { ppd_name, patches } => {
            let fetched = fetch_ppd_async(ctx, &ppd_name).await;
            match finish_fetched_ppd(&ppd_name, fetched, patches) {
                Ok(p) => p,
                Err((code, msg)) => {
                    send_status(&mut outcome.response, code, msg);
                    return;
                }
            }
        }
    };
    commit_add_modify_printer(
        req,
        outcome,
        ctx,
        &prep.name,
        prep.explicit_device_uri,
        prep.ppd_name,
        prepared_ppd,
    );
}

struct PreparedCreateLocalPrinter {
    name: String,
    printer: Printer,
    ppd_stage: PpdPrepStage,
}

fn prevalidate_create_local_printer(
    req: &IppMessage,
    outcome: &mut DispatchOutcome,
    ctx: &Ctx<'_>,
    doc: DocumentInput<'_>,
) -> Option<PreparedCreateLocalPrinter> {
    let pg = req.groups.iter().find(|g| g.tag == tags::PRINTER);
    let attr = |n: &str| -> Option<&Attribute> {
        pg.and_then(|g| g.find(n))
            .or_else(|| req.find(tags::OPERATION, n))
    };
    let Some(name) = attr("printer-name").and_then(attr_text) else {
        send_status(
            &mut outcome.response,
            status::ERROR_BAD_REQUEST,
            "Missing printer-name.",
        );
        return None;
    };
    if let Err(e) = printer::validate_printer_name(&name) {
        send_status(
            &mut outcome.response,
            status::ERROR_BAD_REQUEST,
            format!("Bad printer-name: {e}"),
        );
        return None;
    }

    let policy = ctx.effective_policy_for_dest(Some(&name));
    if !authorize_op(
        ctx,
        outcome,
        &policy,
        op::CUPS_CREATE_LOCAL_PRINTER,
        None,
        Some(&name),
    ) {
        return None;
    }

    let explicit_device_uri = attr("device-uri").and_then(attr_text);
    if let Some(ref uri) = explicit_device_uri {
        if let Err((code, msg)) = validate_device_uri_for_ctx(uri, ctx) {
            send_status(&mut outcome.response, code, msg);
            return None;
        }
    }

    let ppd_name = attr("ppd-name").and_then(attr_text);
    if let Some(ref pn) = ppd_name {
        if let Err(e) = validate_driverd_ppd_name(pn) {
            send_status(&mut outcome.response, status::ERROR_BAD_REQUEST, e);
            return None;
        }
    }

    // Reject colliding existing printer or class BEFORE fetching/writing PPD.
    if ctx.reg().printers.contains_key(&name) {
        send_status(
            &mut outcome.response,
            status::ERROR_NOT_POSSIBLE,
            "A printer or class with that name already exists.",
        );
        return None;
    }

    let Ok(mut p) = Printer::try_new(name.clone(), explicit_device_uri.unwrap_or_default()) else {
        send_status(
            &mut outcome.response,
            status::ERROR_INTERNAL,
            "Failed to initialize printer state.",
        );
        return None;
    };
    p.shared = ctx.default_shared;
    p.accepting = true;
    p.state = pstate::IDLE;

    if let Some(ref ppd) = ppd_name {
        p.options.push(("ppd-name".into(), ppd.clone()));
    }
    if let Some(devid) = attr("printer-device-id")
        .and_then(attr_text)
        .or_else(|| attr("device-id").and_then(attr_text))
    {
        p.options.push(("printer-device-id".into(), devid));
    }
    if let Some(mk) = attr("ppd-make").and_then(attr_text) {
        if p.make_model.is_none() {
            p.make_model = Some(mk);
        }
    }
    if let Err((code, msg)) = apply_common_dest_attrs(&mut p, req, ctx) {
        send_status(&mut outcome.response, code, msg);
        return None;
    }

    let ppd_stage = match prepare_ppd_stage(req, doc, ppd_name.as_deref()) {
        Ok(stage) => stage,
        Err((code, msg)) => {
            send_status(&mut outcome.response, code, msg);
            return None;
        }
    };

    Some(PreparedCreateLocalPrinter {
        name,
        printer: p,
        ppd_stage,
    })
}

fn commit_create_local_printer(
    outcome: &mut DispatchOutcome,
    ctx: &Ctx<'_>,
    name: &str,
    p: Printer,
    prepared_ppd: PreparedPpd,
) {
    let saved_p = p.clone();
    {
        let mut registry = ctx.reg_write();
        if registry.printers.contains_key(name) {
            send_status(
                &mut outcome.response,
                status::ERROR_NOT_POSSIBLE,
                "A printer or class with that name already exists.",
            );
            return;
        }
        // Commit PPD ONLY after re-checking name reservation under `reg_write()` (`BUG-69`).
        if let Err((code, msg)) = commit_prepared_ppd(ctx, name, prepared_ppd) {
            send_status(&mut outcome.response, code, msg);
            return;
        }
        if let Err(e) = registry.try_add(p) {
            send_status(
                &mut outcome.response,
                status::ERROR_INTERNAL,
                format!("Failed to register printer: {e}"),
            );
            return;
        }
    }
    ctx.save_printers();
    ctx.event(
        events::Event::PrinterAdded,
        Some(name),
        None,
        format!("Printer {name} added."),
    );
    ctx.audit("CUPS-Create-Local-Printer", Some(name), "allowed", "added");
    if saved_p.shared {
        ctx.dnssd_publish(&saved_p);
    }

    outcome.response.code = status::OK;
    let g = outcome.response.group_mut(tags::PRINTER);
    let mut add = |n: &str, tag: u8, v: Value| {
        g.attributes.push(Attribute::new(n, tag, vec![v]));
    };
    add(
        "printer-is-accepting-jobs",
        tags::BOOLEAN,
        Value::Boolean(saved_p.accepting),
    );
    add("printer-state", tags::ENUM, Value::Enum(saved_p.state));
    add(
        "printer-state-reasons",
        tags::KEYWORD,
        Value::Keyword("none".into()),
    );
    let scheme = if ctx.is_encrypted { "ipps" } else { "ipp" };
    add(
        "printer-uri-supported",
        tags::URI,
        Value::Uri(
            format!(
                "{scheme}://{}:{}/printers/{}",
                ctx.hostname, ctx.port, saved_p.name
            )
            .into(),
        ),
    );
}

/// Sync `CUPS-Create-Local-Printer` (0x4028).
pub fn create_local_printer(
    req: &IppMessage,
    outcome: &mut DispatchOutcome,
    ctx: &Ctx<'_>,
    doc: DocumentInput<'_>,
) {
    let Some(prep) = prevalidate_create_local_printer(req, outcome, ctx, doc) else {
        return;
    };
    let prepared_ppd = match prep.ppd_stage {
        PpdPrepStage::Ready(p) => p,
        PpdPrepStage::FetchDriverd { ppd_name, patches } => {
            let fetched = fetch_ppd_sync(ctx, &ppd_name);
            match finish_fetched_ppd(&ppd_name, fetched, patches) {
                Ok(p) => p,
                Err((code, msg)) => {
                    send_status(&mut outcome.response, code, msg);
                    return;
                }
            }
        }
    };
    commit_create_local_printer(outcome, ctx, &prep.name, prep.printer, prepared_ppd);
}

/// Async `CUPS-Create-Local-Printer` (0x4028) — runs `cups-driverd cat`
/// without blocking Tokio worker threads (`BUG-69`).
pub async fn create_local_printer_async(
    req: &IppMessage,
    outcome: &mut DispatchOutcome,
    ctx: &Ctx<'_>,
    doc: DocumentInput<'_>,
) {
    let Some(prep) = prevalidate_create_local_printer(req, outcome, ctx, doc) else {
        return;
    };
    let prepared_ppd = match prep.ppd_stage {
        PpdPrepStage::Ready(p) => p,
        PpdPrepStage::FetchDriverd { ppd_name, patches } => {
            let fetched = fetch_ppd_async(ctx, &ppd_name).await;
            match finish_fetched_ppd(&ppd_name, fetched, patches) {
                Ok(p) => p,
                Err((code, msg)) => {
                    send_status(&mut outcome.response, code, msg);
                    return;
                }
            }
        }
    };
    commit_create_local_printer(outcome, ctx, &prep.name, prep.printer, prepared_ppd);
}

/// Cancel all active (non-final) jobs targeting a deleted printer or class,
/// emit `JobCompleted` BEFORE `notify_cancel_job` (`BUG-33`), and remove
/// orphaned printer-scoped subscriptions (`BUG-69`).
fn cleanup_deleted_dest_jobs_and_subs(ctx: &Ctx<'_>, name: &str, is_class: bool) {
    let now = printer::now();
    let mut canceled = Vec::new();
    {
        let mut jobs = ctx.jobs_write();
        for j in jobs.by_id.values_mut() {
            if j.dest == name && !j.state.is_final() {
                j.state = JobState::Canceled;
                j.reasons = vec!["job-canceled-by-operator".into()];
                j.completed_at = Some(now);
                if let Err(e) = j.save(&ctx.request_root) {
                    ctx.report_persist_error(&format!("c{:05}", j.id), &e);
                }
                canceled.push((j.id, j.title.clone()));
            }
        }
    }
    let kind = if is_class { "Class" } else { "Printer" };
    for (jid, jname) in canceled {
        ctx.event_with_state(
            events::Event::JobCompleted,
            Some(name),
            Some(jid),
            Some(JobState::Canceled as i32),
            Some(jname),
            format!("Job {jid} canceled because {kind} {name} was deleted."),
        );
        ctx.notify_cancel_job(jid);
    }

    ctx.event(
        events::Event::PrinterDeleted,
        Some(name),
        None,
        format!("{kind} {name} deleted."),
    );

    let removed_subs = {
        let mut subs = ctx.subs_write();
        let ids: Vec<i32> = subs
            .list(Some(name), None)
            .into_iter()
            .filter(|s| s.job_id.is_none())
            .map(|s| s.id)
            .collect();
        for sid in &ids {
            subs.remove(*sid);
        }
        !ids.is_empty()
    };
    if removed_subs {
        ctx.save_subscriptions();
    }
}

/// `CUPS-Delete-Printer` (0x4004).
pub fn delete_printer(
    _req: &IppMessage,
    outcome: &mut DispatchOutcome,
    ctx: &Ctx<'_>,
    uri_attr: Option<&Attribute>,
) {
    let Some(name) =
        prepare_admin_dest(outcome, ctx, uri_attr, Some(false), op::CUPS_DELETE_PRINTER)
    else {
        return;
    };
    let mut registry = ctx.reg_write();
    if registry.printers.get(&name).is_none_or(Printer::is_class) {
        send_status(
            &mut outcome.response,
            status::ERROR_NOT_FOUND,
            "The printer does not exist.",
        );
        return;
    }
    registry.remove(&name);
    drop(registry);

    let _ = std::fs::remove_file(ctx.server_root.join("ppd").join(format!("{name}.ppd")));
    ctx.save_all_destinations();
    ctx.dnssd_unpublish(&name);
    cleanup_deleted_dest_jobs_and_subs(ctx, &name, false);
    ctx.audit("CUPS-Delete-Printer", Some(&name), "allowed", "deleted");
    outcome.response.code = status::OK;
}

/// `CUPS-Add-Modify-Class` (0x4006).
pub fn add_modify_class(
    req: &IppMessage,
    outcome: &mut DispatchOutcome,
    ctx: &Ctx<'_>,
    uri_attr: Option<&Attribute>,
) {
    let Some(name) = prepare_admin_dest(
        outcome,
        ctx,
        uri_attr,
        Some(true),
        op::CUPS_ADD_MODIFY_CLASS,
    ) else {
        return;
    };

    let pg = req.groups.iter().find(|g| g.tag == tags::PRINTER);
    let member_attr = pg
        .and_then(|g| g.find("member-uris"))
        .or_else(|| req.find(tags::OPERATION, "member-uris"));

    let mut registry = ctx.reg_write();
    if let Some(existing) = registry.printers.get(&name) {
        if !existing.is_class() {
            send_status(
                &mut outcome.response,
                status::ERROR_NOT_POSSIBLE,
                "A printer with that name already exists.",
            );
            return;
        }
    }

    let exists = registry.printers.contains_key(&name);
    let mut class = if let Some(existing) = registry.printers.get(&name) {
        existing.clone()
    } else {
        let Ok(mut c) = Printer::try_new_class(name.clone()) else {
            send_status(
                &mut outcome.response,
                status::ERROR_INTERNAL,
                "Failed to initialize class state.",
            );
            return;
        };
        c.shared = ctx.default_shared;
        c.accepting = true;
        c.state = pstate::IDLE;
        c
    };

    if let Some(ma) = member_attr {
        let mut new_members = Vec::new();
        for val in &ma.values {
            let uri = match val {
                Value::Uri(t) | Value::Name(t) | Value::Text(t) => t.as_str().into_owned(),
                _ => continue,
            };
            let Some(m_name) = dest_name(&uri) else {
                send_status(
                    &mut outcome.response,
                    status::ERROR_BAD_REQUEST,
                    format!("Bad member URI \"{uri}\"."),
                );
                return;
            };
            if m_name == name {
                send_status(
                    &mut outcome.response,
                    status::ERROR_NOT_POSSIBLE,
                    "A class cannot contain itself.",
                );
                return;
            }
            let Some(member) = registry.printers.get(&m_name) else {
                send_status(
                    &mut outcome.response,
                    status::ERROR_NOT_FOUND,
                    format!("Member printer \"{m_name}\" does not exist."),
                );
                return;
            };
            if member.is_class() {
                send_status(
                    &mut outcome.response,
                    status::ERROR_NOT_POSSIBLE,
                    "A class cannot contain another class.",
                );
                return;
            }
            if !new_members.iter().any(|x| x == &m_name) {
                new_members.push(m_name);
            }
        }
        class.members = new_members;
    }

    if let Err((code, msg)) = apply_common_dest_attrs(&mut class, req, ctx) {
        send_status(&mut outcome.response, code, msg);
        return;
    }

    let shared = class.shared;
    if let Err(e) = registry.try_add(class.clone()) {
        send_status(
            &mut outcome.response,
            status::ERROR_INTERNAL,
            format!("Failed to register class: {e}"),
        );
        return;
    }
    drop(registry);

    ctx.save_classes();
    ctx.event(
        if exists {
            events::Event::PrinterModified
        } else {
            events::Event::PrinterAdded
        },
        Some(&name),
        None,
        format!(
            "Class {name} {}.",
            if exists { "modified" } else { "added" }
        ),
    );
    ctx.audit(
        "CUPS-Add-Modify-Class",
        Some(&name),
        "allowed",
        if exists { "modified" } else { "added" },
    );
    if shared {
        ctx.dnssd_publish(&class);
    } else {
        ctx.dnssd_unpublish(&name);
    }
    outcome.response.code = status::OK;
}

/// `CUPS-Delete-Class` (0x4007).
pub fn delete_class(
    _req: &IppMessage,
    outcome: &mut DispatchOutcome,
    ctx: &Ctx<'_>,
    uri_attr: Option<&Attribute>,
) {
    let Some(name) = prepare_admin_dest(outcome, ctx, uri_attr, Some(true), op::CUPS_DELETE_CLASS)
    else {
        return;
    };
    let mut registry = ctx.reg_write();
    if !registry.printers.get(&name).is_some_and(Printer::is_class) {
        send_status(
            &mut outcome.response,
            status::ERROR_NOT_FOUND,
            "The class does not exist.",
        );
        return;
    }
    registry.remove(&name);
    drop(registry);

    ctx.save_all_destinations();
    ctx.dnssd_unpublish(&name);
    cleanup_deleted_dest_jobs_and_subs(ctx, &name, true);
    ctx.audit("CUPS-Delete-Class", Some(&name), "allowed", "deleted");
    outcome.response.code = status::OK;
}

/// `CUPS-Set-Default` (0x400a).
pub fn set_default(
    _req: &IppMessage,
    outcome: &mut DispatchOutcome,
    ctx: &Ctx<'_>,
    uri_attr: Option<&Attribute>,
) {
    let Some(name) = prepare_admin_dest(outcome, ctx, uri_attr, None, op::CUPS_SET_DEFAULT) else {
        return;
    };
    let mut registry = ctx.reg_write();
    if !registry.printers.contains_key(&name) {
        send_status(
            &mut outcome.response,
            status::ERROR_NOT_FOUND,
            "The printer or class does not exist.",
        );
        return;
    }
    registry.default = Some(name.clone());
    drop(registry);

    ctx.save_all_destinations();
    ctx.audit("CUPS-Set-Default", Some(&name), "allowed", "set default");
    outcome.response.code = status::OK;
}

/// `Pause-Printer`, `Pause-Printer-After-Current-Job`, `Shutdown-Printer`,
/// `Deactivate-Printer`, `Resume-Printer`, `Restart-Printer`,
/// `Startup-Printer`, `Activate-Printer`.
pub fn set_printer_state(
    req: &IppMessage,
    outcome: &mut DispatchOutcome,
    ctx: &Ctx<'_>,
    uri_attr: Option<&Attribute>,
    state: i32,
) {
    let Some(name) = prepare_admin_dest(outcome, ctx, uri_attr, None, req.code) else {
        return;
    };
    let mut registry = ctx.reg_write();
    let Some(p) = registry.printers.get_mut(&name) else {
        send_status(
            &mut outcome.response,
            status::ERROR_NOT_FOUND,
            "The printer or class does not exist.",
        );
        return;
    };
    p.state = state;
    p.state_time = printer::now();
    if let Some(msg) = req
        .find(tags::OPERATION, "printer-state-message")
        .and_then(attr_text)
    {
        p.state_message = msg;
    }
    if req.code == op::DEACTIVATE_PRINTER || req.code == op::SHUTDOWN_PRINTER {
        p.accepting = false;
    } else if req.code == op::ACTIVATE_PRINTER || req.code == op::STARTUP_PRINTER {
        p.accepting = true;
    }
    let is_class = p.is_class();
    let shared = p.shared;
    let saved_p = p.clone();
    drop(registry);

    if is_class {
        ctx.save_classes();
    } else {
        ctx.save_printers();
    }
    let ev = if state == pstate::STOPPED {
        events::Event::PrinterStopped
    } else {
        events::Event::PrinterStateChanged
    };
    ctx.event(
        ev,
        Some(&name),
        None,
        format!("Printer {name} state changed to {state}."),
    );
    ctx.audit(
        op::name(req.code),
        Some(&name),
        "allowed",
        format!("state={state}"),
    );
    if shared {
        ctx.dnssd_publish(&saved_p);
    }
    outcome.response.code = status::OK;
}

/// `CUPS-Accept-Jobs`/`Enable-Printer` and `CUPS-Reject-Jobs`/`Disable-Printer`.
pub fn set_accepting(
    req: &IppMessage,
    outcome: &mut DispatchOutcome,
    ctx: &Ctx<'_>,
    uri_attr: Option<&Attribute>,
    accepting: bool,
) {
    let Some(name) = prepare_admin_dest(outcome, ctx, uri_attr, None, req.code) else {
        return;
    };
    let mut registry = ctx.reg_write();
    let Some(p) = registry.printers.get_mut(&name) else {
        send_status(
            &mut outcome.response,
            status::ERROR_NOT_FOUND,
            "The printer or class does not exist.",
        );
        return;
    };
    p.accepting = accepting;
    if accepting {
        // Remove only rejection-related state reasons so unrelated reasons such
        // as `hold-new-jobs`, `paused`, or hardware faults are preserved (`BUG-69`).
        p.reasons.retain(|r| {
            !matches!(
                r.as_str(),
                "none"
                    | "rejecting-jobs"
                    | "spool-area-full"
                    | "moving-to-paused"
                    | "shutdown"
                    | "stopping"
            ) && !r.starts_with("cups-reject")
        });
    } else {
        if let Some(r) = req
            .find(tags::OPERATION, "printer-state-message")
            .and_then(attr_text)
        {
            p.state_message = r;
        }
        if let Some(reasons) = req.find(tags::OPERATION, "printer-state-reasons") {
            for v in &reasons.values {
                if let Value::Keyword(t) | Value::Text(t) = v {
                    let s = t.as_str();
                    if !s.is_empty() && s != "none" && !p.reasons.iter().any(|r| r == s.as_ref()) {
                        p.reasons.push(s.into_owned());
                    }
                }
            }
        }
    }
    let is_class = p.is_class();
    drop(registry);

    if is_class {
        ctx.save_classes();
    } else {
        ctx.save_printers();
    }
    ctx.event(
        events::Event::PrinterStateChanged,
        Some(&name),
        None,
        format!("Printer {name} accepting={accepting}."),
    );
    ctx.audit(
        op::name(req.code),
        Some(&name),
        "allowed",
        format!("accepting={accepting}"),
    );
    outcome.response.code = status::OK;
}

/// `Hold-New-Jobs` (0x0025) — place new jobs submitted to this destination into
/// `pending-held` state until `Release-Held-New-Jobs` is called.
pub fn hold_new_jobs(
    _req: &IppMessage,
    outcome: &mut DispatchOutcome,
    ctx: &Ctx<'_>,
    uri_attr: Option<&Attribute>,
) {
    let Some(name) = prepare_admin_dest(outcome, ctx, uri_attr, None, op::HOLD_NEW_JOBS) else {
        return;
    };
    let mut registry = ctx.reg_write();
    let Some(p) = registry.printers.get_mut(&name) else {
        send_status(
            &mut outcome.response,
            status::ERROR_NOT_FOUND,
            "The printer or class does not exist.",
        );
        return;
    };
    if !p.options.iter().any(|(k, _)| k == "hold-new-jobs") {
        p.options.push(("hold-new-jobs".into(), "true".into()));
    }
    if !p.reasons.iter().any(|r| r == "hold-new-jobs") {
        p.reasons.push("hold-new-jobs".into());
    }
    p.state_time = printer::now();
    let is_class = p.is_class();
    drop(registry);

    if is_class {
        ctx.save_classes();
    } else {
        ctx.save_printers();
    }
    ctx.event(
        events::Event::PrinterStateChanged,
        Some(&name),
        None,
        format!("Printer {name} is now holding new jobs."),
    );
    ctx.audit("Hold-New-Jobs", Some(&name), "allowed", "holding new jobs");
    outcome.response.code = status::OK;
}

/// `Release-Held-New-Jobs` (0x0026) — clear the hold-new-jobs flag and release
/// held jobs on this destination back to `Pending`.
pub fn release_held_new_jobs(
    _req: &IppMessage,
    outcome: &mut DispatchOutcome,
    ctx: &Ctx<'_>,
    uri_attr: Option<&Attribute>,
) {
    let Some(name) = prepare_admin_dest(outcome, ctx, uri_attr, None, op::RELEASE_HELD_NEW_JOBS)
    else {
        return;
    };
    let mut registry = ctx.reg_write();
    let Some(p) = registry.printers.get_mut(&name) else {
        send_status(
            &mut outcome.response,
            status::ERROR_NOT_FOUND,
            "The printer or class does not exist.",
        );
        return;
    };
    p.options.retain(|(k, _)| k != "hold-new-jobs");
    p.reasons.retain(|r| r != "hold-new-jobs");
    p.state_time = printer::now();
    let is_class = p.is_class();
    drop(registry);

    // Release ONLY jobs held due to `hold-new-jobs` (never jobs explicitly held
    // by users via `Hold-Job` or `job-hold-until`).
    let mut released_ids = Vec::new();
    {
        let mut jobs = ctx.jobs_write();
        for j in jobs.by_id.values_mut() {
            if j.dest == name
                && j.state == JobState::PendingHeld
                && !j.files.is_empty()
                && j.reasons.iter().any(|r| r == "hold-new-jobs")
            {
                j.state = JobState::Pending;
                j.hold_until = None;
                j.reasons = vec!["none".into()];
                if let Err(e) = j.save(&ctx.request_root) {
                    ctx.report_persist_error(&format!("c{:05}", j.id), &e);
                }
                released_ids.push(j.id);
            }
        }
    }
    for jid in &released_ids {
        ctx.event_with_state(
            events::Event::JobStateChanged,
            Some(&name),
            Some(*jid),
            Some(JobState::Pending as i32),
            None,
            format!("Job {jid} released."),
        );
    }

    if is_class {
        ctx.save_classes();
    } else {
        ctx.save_printers();
    }
    ctx.event(
        events::Event::PrinterStateChanged,
        Some(&name),
        None,
        format!(
            "Printer {name} released {} held job(s).",
            released_ids.len()
        ),
    );
    ctx.audit(
        "Release-Held-New-Jobs",
        Some(&name),
        "allowed",
        format!("released={}", released_ids.len()),
    );
    outcome.response.code = status::OK;
}

/// `Set-Printer-Attributes` (0x0013) — RFC 3380 strictly restricted to
/// `printer-settable-attributes-supported` (`BUG-32`).
pub fn set_printer_attributes(
    req: &IppMessage,
    outcome: &mut DispatchOutcome,
    ctx: &Ctx<'_>,
    uri_attr: Option<&Attribute>,
) {
    let Some(name) = prepare_admin_dest(outcome, ctx, uri_attr, None, op::SET_PRINTER_ATTRIBUTES)
    else {
        return;
    };

    let mut registry = ctx.reg_write();
    let Some(existing) = registry.printers.get(&name) else {
        send_status(
            &mut outcome.response,
            status::ERROR_NOT_FOUND,
            "The printer or class does not exist.",
        );
        return;
    };

    // Enforce RFC 3380 settable allowlist strictly (`BUG-32`): reject any
    // non-settable attribute (e.g. `device-uri`, `printer-op-policy`,
    // `printer-state`, `printer-is-shared`, ACLs) with
    // `ERROR_ATTRIBUTES_NOT_SETTABLE` and `tags::NOTSETTABLE` in
    // `tags::UNSUPPORTED_GROUP`.
    let mut not_settable: Vec<String> = Vec::new();
    for g in &req.groups {
        if g.tag == tags::PRINTER {
            for a in &g.attributes {
                let aname = a.name.as_str();
                if !PRINTER_SETTABLE_ATTRS.contains(&aname.as_ref()) {
                    not_settable.push(aname.into_owned());
                }
            }
        } else if g.tag == tags::OPERATION {
            for a in &g.attributes {
                let aname = a.name.as_str();
                if !SET_PRINTER_OP_ATTRS.contains(&aname.as_ref())
                    && !PRINTER_SETTABLE_ATTRS.contains(&aname.as_ref())
                {
                    not_settable.push(aname.into_owned());
                }
            }
        }
    }
    if !not_settable.is_empty() {
        let ug = outcome.response.group_mut(tags::UNSUPPORTED_GROUP);
        for attr_name in &not_settable {
            ug.attributes.push(Attribute::new(
                attr_name.as_str(),
                tags::NOTSETTABLE,
                vec![Value::NotSettable],
            ));
        }
        send_status(
            &mut outcome.response,
            status::ERROR_ATTRIBUTES_NOT_SETTABLE,
            format!("Attribute(s) not settable: {}.", not_settable.join(", ")),
        );
        return;
    }

    // Mutate and validate a clone first so a validation error never leaves
    // partial mutations in the live registry.
    let mut candidate = existing.clone();
    for g in &req.groups {
        if g.tag != tags::PRINTER && g.tag != tags::OPERATION {
            continue;
        }
        for a in &g.attributes {
            let aname = a.name.as_str();
            if !PRINTER_SETTABLE_ATTRS.contains(&aname.as_ref()) {
                continue;
            }
            let val_opt = if matches!(
                a.values.first(),
                Some(Value::NoValue | Value::Unknown | Value::DeleteAttr)
            ) {
                None
            } else if let Some(v) = attr_text(a) {
                Some(v)
            } else {
                send_status(
                    &mut outcome.response,
                    status::ERROR_ATTRIBUTES_OR_VALUES,
                    format!("Bad value for \"{aname}\"."),
                );
                return;
            };
            match aname.as_ref() {
                "printer-geo-location" => candidate.geo_location = val_opt,
                "printer-info" => candidate.info = val_opt,
                "printer-location" => candidate.location = val_opt,
                "printer-organization" => candidate.organization = val_opt,
                "printer-organizational-unit" => candidate.organizational_unit = val_opt,
                _ => {}
            }
        }
    }
    candidate.config_time = printer::now();
    let is_class = candidate.is_class();
    let shared = candidate.shared;
    let saved_p = candidate.clone();
    registry.printers.insert(name.clone(), candidate);
    drop(registry);

    if is_class {
        ctx.save_classes();
    } else {
        ctx.save_printers();
    }
    ctx.event(
        events::Event::PrinterConfigChanged,
        Some(&name),
        None,
        format!("Printer {name} attributes updated."),
    );
    ctx.audit("Set-Printer-Attributes", Some(&name), "allowed", "updated");
    if shared {
        ctx.dnssd_publish(&saved_p);
    } else {
        ctx.dnssd_unpublish(&name);
    }
    outcome.response.code = status::OK;
}

/// `Identify-Printer` (0x003c).
pub fn identify_printer(
    req: &IppMessage,
    outcome: &mut DispatchOutcome,
    ctx: &Ctx<'_>,
    uri_attr: Option<&Attribute>,
) {
    let Some(name) = prepare_admin_dest(outcome, ctx, uri_attr, None, op::IDENTIFY_PRINTER) else {
        return;
    };
    if ctx.reg().find(&name).is_none() {
        send_status(
            &mut outcome.response,
            status::ERROR_NOT_FOUND,
            "The printer does not exist.",
        );
        return;
    }
    let actions = req.find(tags::OPERATION, "identify-actions").map_or_else(
        || "display".into(),
        |a| {
            a.values
                .iter()
                .filter_map(|v| match v {
                    Value::Keyword(k) => Some(k.as_str().as_ref().to_string()),
                    _ => None,
                })
                .collect::<Vec<_>>()
                .join(",")
        },
    );
    ctx.event(
        events::Event::PrinterStateChanged,
        Some(&name),
        None,
        format!("Identify-Printer: actions={actions}"),
    );
    outcome.response.code = status::OK;
}

// ==================== Helpers: cups-deviced & cups-driverd ====================

struct DeviceFilters {
    limit: usize,
    include_schemes: Vec<String>,
    exclude_schemes: Vec<String>,
}

fn collect_scheme_list(req: &IppMessage, name: &str) -> Vec<String> {
    let Some(attr) = req.find(tags::OPERATION, name) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for v in &attr.values {
        if let Value::Keyword(t) | Value::Name(t) | Value::Text(t) | Value::UriScheme(t) = v {
            for part in t.as_str().split(',') {
                let s = part.trim();
                if !s.is_empty() && !s.bytes().any(|b| b < 0x20 || b == 0x7f) {
                    out.push(s.to_ascii_lowercase());
                }
            }
        }
    }
    out
}

fn deviced_spec_and_filters(
    req: &IppMessage,
    ctx: &Ctx<'_>,
) -> Result<(HelperSpec, DeviceFilters), (u16, String)> {
    let limit = match int_attr(req, "limit") {
        Some(v) if v < 0 => {
            return Err((
                status::ERROR_ATTRIBUTES_OR_VALUES,
                format!("Bad limit {v}."),
            ));
        }
        Some(v) => usize::try_from(v).unwrap_or(0),
        None => 0,
    };
    let max_timeout_secs = ctx.helper_timeout.as_secs().clamp(1, 60);
    let (timeout_arg, helper_timeout) = match int_attr(req, "timeout") {
        Some(v) if v <= 0 => {
            return Err((
                status::ERROR_ATTRIBUTES_OR_VALUES,
                format!("Bad timeout {v}."),
            ));
        }
        Some(v) => {
            let secs = u64::try_from(v).unwrap_or(1).clamp(1, max_timeout_secs);
            (secs, Duration::from_secs(secs).min(ctx.helper_timeout))
        }
        None => (max_timeout_secs, ctx.helper_timeout),
    };
    let include_schemes = collect_scheme_list(req, "include-schemes");
    let exclude_schemes = collect_scheme_list(req, "exclude-schemes");
    // Only pass `limit` to `cups-deviced` when no scheme filtering is needed so
    // the helper does not truncate matching entries before scheme filtering.
    let helper_limit = if include_schemes.is_empty() && exclude_schemes.is_empty() {
        limit
    } else {
        0
    };
    let spec = HelperSpec {
        program: ctx.server_bin.join("daemon").join("cups-deviced"),
        args: vec![
            req.request_id.to_string(),
            helper_limit.to_string(),
            timeout_arg.to_string(),
            ctx.server_bin
                .join("backend")
                .to_string_lossy()
                .into_owned(),
        ],
        env: Vec::new(),
        timeout: helper_timeout,
        max_stdout: MAX_HELPER_STDOUT,
    };
    Ok((
        spec,
        DeviceFilters {
            limit,
            include_schemes,
            exclude_schemes,
        },
    ))
}

fn emit_devices_output(
    outcome: &mut DispatchOutcome,
    out: Option<HelperOutput>,
    filters: &DeviceFilters,
) {
    let Some(out) = out else {
        send_status(
            &mut outcome.response,
            status::ERROR_INTERNAL,
            "cannot run cups-deviced",
        );
        return;
    };
    if !out.success {
        send_status(
            &mut outcome.response,
            status::ERROR_INTERNAL,
            "cups-deviced failed or timed out",
        );
        return;
    }
    outcome.response.code = status::OK;
    let mut emitted = 0usize;
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let mut it = line.splitn(3, ' ');
        let (Some(class_), Some(uri), body) = (it.next(), it.next(), it.next()) else {
            continue;
        };
        let scheme = uri.split_once(':').map_or(uri, |(s, _)| s);
        if !filters.include_schemes.is_empty()
            && !filters
                .include_schemes
                .iter()
                .any(|s| s.eq_ignore_ascii_case(scheme))
        {
            continue;
        }
        if filters
            .exclude_schemes
            .iter()
            .any(|s| s.eq_ignore_ascii_case(scheme))
        {
            continue;
        }
        if filters.limit > 0 && emitted >= filters.limit {
            break;
        }
        let q = quoted_fields(body.unwrap_or(""));
        let (mm, info, devid) = (
            q.first().cloned().unwrap_or_default(),
            q.get(1).cloned().unwrap_or_default(),
            q.get(2).cloned().unwrap_or_default(),
        );
        let g = outcome.response.new_group_mut(tags::PRINTER);
        g.attributes.push(Attribute::new(
            "device-class",
            tags::KEYWORD,
            vec![Value::Keyword(class_.into())],
        ));
        g.attributes.push(Attribute::new(
            "device-uri",
            tags::URI,
            vec![Value::Uri(printer::redact_device_uri(uri).into())],
        ));
        g.attributes.push(Attribute::new(
            "device-make-and-model",
            tags::TEXT,
            vec![Value::Text(mm.into())],
        ));
        g.attributes.push(Attribute::new(
            "device-info",
            tags::TEXT,
            vec![Value::Text(info.into())],
        ));
        g.attributes.push(Attribute::new(
            "device-id",
            tags::TEXT,
            vec![Value::Text(devid.into())],
        ));
        emitted += 1;
    }
}

/// Sync `CUPS-Get-Devices` (0x400b) with authorization enforcement.
pub fn get_devices_sync(req: &IppMessage, outcome: &mut DispatchOutcome, ctx: &Ctx<'_>) {
    let policy = ctx.effective_policy_for_dest(None);
    if !authorize_op(ctx, outcome, &policy, op::CUPS_GET_DEVICES, None, None) {
        return;
    }
    let (spec, filters) = match deviced_spec_and_filters(req, ctx) {
        Ok(v) => v,
        Err((code, msg)) => {
            send_status(&mut outcome.response, code, msg);
            return;
        }
    };
    let out = run_helper_sync(&spec);
    emit_devices_output(outcome, out, &filters);
}

/// Async `CUPS-Get-Devices` (0x400b) — never blocks Tokio workers.
pub async fn get_devices_async(req: &IppMessage, outcome: &mut DispatchOutcome, ctx: &Ctx<'_>) {
    let policy = ctx.effective_policy_for_dest(None);
    if !authorize_op(ctx, outcome, &policy, op::CUPS_GET_DEVICES, None, None) {
        return;
    }
    let (spec, filters) = match deviced_spec_and_filters(req, ctx) {
        Ok(v) => v,
        Err((code, msg)) => {
            send_status(&mut outcome.response, code, msg);
            return;
        }
    };
    let out = run_helper_async(spec).await;
    emit_devices_output(outcome, out, &filters);
}

/// Percent-encode a `cups-driverd list` filter value so whitespace, `=`, `%`,
/// and special characters cannot inject extra `key=value` filter tokens (`BUG-109`).
fn percent_encode_driverd_filter_value(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        let safe = b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'-' | b'_' | b'.' | b'~' | b',' | b':' | b';' | b'/' | b'(' | b')'
            );
        if safe {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

fn driverd_list_spec(req: &IppMessage, ctx: &Ctx<'_>) -> Result<HelperSpec, (u16, String)> {
    let limit = match int_attr(req, "limit") {
        Some(v) if v < 0 => {
            return Err((
                status::ERROR_ATTRIBUTES_OR_VALUES,
                format!("Bad limit {v}."),
            ));
        }
        Some(v) => v.to_string(),
        None => "0".into(),
    };
    let mut opts = String::new();
    for name in [
        "ppd-device-id",
        "ppd-natural-language",
        "ppd-make",
        "ppd-make-and-model",
        "ppd-product",
        "ppd-psversion",
        "ppd-type",
        "include-schemes",
        "exclude-schemes",
    ] {
        let Some(attr) = req.find(tags::OPERATION, name) else {
            continue;
        };
        let vals: Vec<String> = attr
            .values
            .iter()
            .filter_map(|v| match v {
                Value::Text(t)
                | Value::Name(t)
                | Value::Keyword(t)
                | Value::NaturalLanguage(t)
                | Value::UriScheme(t) => Some(t.as_str().into_owned()),
                Value::TextWithLanguage { text, .. } | Value::NameWithLanguage { text, .. } => {
                    Some(text.as_str().into_owned())
                }
                _ => None,
            })
            .filter(|v| !v.is_empty() && !v.bytes().any(|b| b < 0x20 || b == 0x7f))
            .collect();
        if vals.is_empty() {
            continue;
        }
        let joined = if matches!(name, "include-schemes" | "exclude-schemes") {
            vals.join(",")
        } else {
            vals[0].clone()
        };
        let encoded = percent_encode_driverd_filter_value(&joined);
        let _ = write!(opts, "{name}={encoded} ");
    }
    Ok(HelperSpec {
        program: ctx.server_bin.join("daemon").join("cups-driverd"),
        args: vec!["list".into(), "0".into(), limit, opts.trim().into()],
        env: ctx.driverd_env(),
        timeout: ctx.helper_timeout,
        max_stdout: MAX_HELPER_STDOUT,
    })
}

fn emit_ppds_output(outcome: &mut DispatchOutcome, out: Option<HelperOutput>) {
    let Some(out) = out else {
        send_status(
            &mut outcome.response,
            status::ERROR_INTERNAL,
            "cannot run cups-driverd",
        );
        return;
    };
    if !out.success {
        send_status(
            &mut outcome.response,
            status::ERROR_INTERNAL,
            "cups-driverd failed or timed out",
        );
        return;
    }
    outcome.response.code = status::OK;
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let Some(body) = line.strip_prefix("ppd ") else {
            continue;
        };
        let q = quoted_fields(body);
        let name = q.first().cloned().unwrap_or_default();
        if name.is_empty() {
            continue;
        }
        let g = outcome.response.new_group_mut(tags::PRINTER);
        let attrs = [
            ("ppd-name", tags::NAME, name),
            (
                "ppd-make-and-model",
                tags::TEXT,
                q.get(1).cloned().unwrap_or_default(),
            ),
            (
                "ppd-device-id",
                tags::TEXT,
                q.get(2).cloned().unwrap_or_default(),
            ),
            (
                "ppd-product",
                tags::TEXT,
                q.get(3).cloned().unwrap_or_default(),
            ),
            (
                "ppd-psversion",
                tags::TEXT,
                q.get(4).cloned().unwrap_or_default(),
            ),
            (
                "ppd-type",
                tags::KEYWORD,
                q.get(5).cloned().unwrap_or_default(),
            ),
            ("ppd-natural-language", tags::LANGUAGE, "en".to_string()),
        ];
        for (an, tag, av) in attrs {
            if av.is_empty() {
                continue;
            }
            g.attributes
                .push(Attribute::new(an, tag, vec![scalar_value(tag, av)]));
        }
    }
}

/// Sync `CUPS-Get-PPDs` (0x400c).
pub fn get_ppds_sync(req: &IppMessage, outcome: &mut DispatchOutcome, ctx: &Ctx<'_>) {
    let policy = ctx.effective_policy_for_dest(None);
    if !authorize_op(ctx, outcome, &policy, op::CUPS_GET_PPDS, None, None) {
        return;
    }
    let spec = match driverd_list_spec(req, ctx) {
        Ok(s) => s,
        Err((code, msg)) => {
            send_status(&mut outcome.response, code, msg);
            return;
        }
    };
    let out = run_helper_sync(&spec);
    emit_ppds_output(outcome, out);
}

/// Async `CUPS-Get-PPDs` (0x400c).
pub async fn get_ppds_async(req: &IppMessage, outcome: &mut DispatchOutcome, ctx: &Ctx<'_>) {
    let policy = ctx.effective_policy_for_dest(None);
    if !authorize_op(ctx, outcome, &policy, op::CUPS_GET_PPDS, None, None) {
        return;
    }
    let spec = match driverd_list_spec(req, ctx) {
        Ok(s) => s,
        Err((code, msg)) => {
            send_status(&mut outcome.response, code, msg);
            return;
        }
    };
    let out = run_helper_async(spec).await;
    emit_ppds_output(outcome, out);
}

enum PpdResolution {
    Ready(Vec<u8>),
    Driverd(String),
}

/// Validate, authorize, and resolve `CUPS-Get-PPD` target (`file:` safely
/// contained under allowed PPD roots, or validated `cups-driverd` model name).
fn resolve_get_ppd(
    req: &IppMessage,
    outcome: &mut DispatchOutcome,
    ctx: &Ctx<'_>,
) -> Option<PpdResolution> {
    let mut target_printer: Option<Printer> = None;
    let name =
        if let Some(explicit_name) = req.find(tags::OPERATION, "ppd-name").and_then(attr_text) {
            if let Some(qname) = file_ppd_queue_candidate(&explicit_name, &ctx.server_root) {
                target_printer = ctx.reg().find(&qname).cloned();
            }
            Some(explicit_name)
        } else {
            req.find(tags::OPERATION, "printer-uri")
                .and_then(attr_text)
                .and_then(|u| {
                    let registry = ctx.reg();
                    registry.validate_dest(&u).map(|(p, _)| {
                        target_printer = Some(p.clone());
                        if ctx
                            .server_root
                            .join("ppd")
                            .join(format!("{}.ppd", p.name))
                            .is_file()
                        {
                            // Include explicit `.ppd` suffix so queue names
                            // ending in `.ppd` (e.g. `my.ppd`) resolve to
                            // `my.ppd.ppd` (`BUG-71`).
                            return format!("file:{}.ppd", p.name);
                        }
                        p.options
                            .iter()
                            .find(|(n, _)| n.eq_ignore_ascii_case("ppd-name"))
                            .map_or_else(|| "everywhere".to_string(), |(_, v)| v.clone())
                    })
                })
        };

    let policy = ctx
        .effective_policy_name(target_printer.as_ref())
        .to_string();
    if !authorize_op(
        ctx,
        outcome,
        &policy,
        op::CUPS_GET_PPD,
        None,
        target_printer.as_ref().map(|p| p.name.as_str()),
    ) {
        return None;
    }
    if let Some(ref p) = target_printer {
        if !enforce_printer_user_allowed(ctx, outcome, p, op::CUPS_GET_PPD) {
            return None;
        }
    }

    let Some(name) = name else {
        send_status(
            &mut outcome.response,
            status::ERROR_NOT_FOUND,
            "No PPD name or printer PPD.",
        );
        return None;
    };

    if name.to_ascii_lowercase().starts_with("file:") {
        match resolve_safe_file_ppd(&name, &ctx.ppd_roots()) {
            Ok(bytes) => return Some(PpdResolution::Ready(bytes)),
            Err(PpdLookupError::Forbidden) => {
                send_status(
                    &mut outcome.response,
                    status::ERROR_FORBIDDEN,
                    "PPD path outside allowed directories.",
                );
                ctx.audit(
                    "CUPS-Get-PPD",
                    Some(&name),
                    "denied",
                    "PPD path traversal blocked",
                );
                return None;
            }
            Err(PpdLookupError::NotFound) => {
                send_status(
                    &mut outcome.response,
                    status::ERROR_NOT_FOUND,
                    "PPD not found.",
                );
                return None;
            }
        }
    }

    if let Err(e) = validate_driverd_ppd_name(&name) {
        send_status(&mut outcome.response, status::ERROR_FORBIDDEN, e);
        ctx.audit("CUPS-Get-PPD", Some(&name), "denied", "invalid ppd-name");
        return None;
    }
    Some(PpdResolution::Driverd(name))
}

fn driverd_cat_spec(ctx: &Ctx<'_>, name: &str) -> HelperSpec {
    HelperSpec {
        program: ctx.server_bin.join("daemon").join("cups-driverd"),
        args: vec!["cat".into(), name.into()],
        env: ctx.driverd_env(),
        timeout: ctx.helper_timeout,
        max_stdout: MAX_PPD_BYTES,
    }
}

fn fetch_ppd_sync(ctx: &Ctx<'_>, name: &str) -> Option<Vec<u8>> {
    validate_driverd_ppd_name(name).ok()?;
    let out = run_helper_sync(&driverd_cat_spec(ctx, name))?;
    out.success.then_some(out.stdout)
}

async fn fetch_ppd_async(ctx: &Ctx<'_>, name: &str) -> Option<Vec<u8>> {
    validate_driverd_ppd_name(name).ok()?;
    let out = run_helper_async(driverd_cat_spec(ctx, name)).await?;
    out.success.then_some(out.stdout)
}

/// Sync `CUPS-Get-PPD` (0x400f).
pub fn get_ppd_sync(req: &IppMessage, outcome: &mut DispatchOutcome, ctx: &Ctx<'_>) {
    match resolve_get_ppd(req, outcome, ctx) {
        None => {}
        Some(PpdResolution::Ready(bytes)) => {
            outcome.response.code = status::OK;
            outcome.response.document = bytes;
        }
        Some(PpdResolution::Driverd(name)) => match fetch_ppd_sync(ctx, &name) {
            Some(bytes) => {
                outcome.response.code = status::OK;
                outcome.response.document = bytes;
            }
            None => send_status(
                &mut outcome.response,
                status::ERROR_NOT_FOUND,
                format!("PPD \"{name}\" not found."),
            ),
        },
    }
}

/// Async `CUPS-Get-PPD` (0x400f) — never blocks Tokio workers.
pub async fn get_ppd_async(req: &IppMessage, outcome: &mut DispatchOutcome, ctx: &Ctx<'_>) {
    match resolve_get_ppd(req, outcome, ctx) {
        None => {}
        Some(PpdResolution::Ready(bytes)) => {
            outcome.response.code = status::OK;
            outcome.response.document = bytes;
        }
        Some(PpdResolution::Driverd(name)) => {
            let fetched = run_helper_async(driverd_cat_spec(ctx, &name))
                .await
                .and_then(|o| o.success.then_some(o.stdout));
            match fetched {
                Some(bytes) => {
                    outcome.response.code = status::OK;
                    outcome.response.document = bytes;
                }
                None => send_status(
                    &mut outcome.response,
                    status::ERROR_NOT_FOUND,
                    format!("PPD \"{name}\" not found."),
                ),
            }
        }
    }
}

/// Split `"a" "b" "c"` quoted fields (handles embedded spaces).
fn quoted_fields(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut inq = false;
    for c in s.chars() {
        match c {
            '"' => {
                if inq {
                    out.push(std::mem::take(&mut cur));
                }
                inq = !inq;
            }
            c if inq => cur.push(c),
            _ => {}
        }
    }
    out
}

fn scalar_value(tag: u8, s: String) -> Value {
    if tag == tags::URI {
        Value::Uri(s.into())
    } else if tag == tags::NAME {
        Value::Name(s.into())
    } else if tag == tags::KEYWORD {
        Value::Keyword(s.into())
    } else if tag == tags::LANGUAGE {
        Value::NaturalLanguage(s.into())
    } else if tag == tags::CHARSET {
        Value::Charset(s.into())
    } else {
        Value::Text(s.into())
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
    fn admin_internal_helpers_and_lock_recheck_branches() {
        // scalar_value URI and Charset branches.
        assert!(matches!(
            scalar_value(tags::URI, "ipp://a/b".into()),
            Value::Uri(_)
        ));
        assert!(matches!(
            scalar_value(tags::CHARSET, "utf-8".into()),
            Value::Charset(_)
        ));

        let cfg = Config {
            cupsd: CupsdConfig::defaults(),
            files: CupsFilesConfig::defaults(),
        };
        let mut reg_val = Registry::default();
        let cls = Printer::try_new_class("cls_existing").unwrap();
        reg_val.add(cls);
        let registry = RwLock::new(reg_val);
        let jobs = RwLock::new(Jobs::default());
        let mime = MimeDb::default();
        let subs = RwLock::new(Subscriptions::new());
        let dnssd = RwLock::new(None);
        let mut ctx = Ctx::new(&registry, &cfg, 631, &jobs, &mime, &subs, &dnssd);
        ctx.policies = vec!["custom-pol".into()];

        // prepare_admin_dest with None uri_attr returns ERROR_BAD_REQUEST.
        let mut out = DispatchOutcome::new(IppMessage::new(0));
        assert!(prepare_admin_dest(&mut out, &ctx, None, None, op::PAUSE_PRINTER).is_none());
        assert_eq!(out.response.code, status::ERROR_BAD_REQUEST);

        // apply_common_dest_attrs policy fallback when policy_defs is empty.
        let mut p = Printer::new("p1", "ipp://p/ipp");
        let mut req = IppMessage::new(op::CUPS_ADD_MODIFY_PRINTER);
        req.push(
            tags::PRINTER,
            Attribute::new(
                "printer-op-policy",
                tags::NAME,
                vec![Value::Name("custom-pol".into())],
            ),
        );
        apply_common_dest_attrs(&mut p, &req, &ctx).unwrap();
        assert_eq!(p.op_policy.as_deref(), Some("custom-pol"));

        // commit_add_modify_printer collision re-check when name became a class.
        let mut out2 = DispatchOutcome::new(IppMessage::new(0));
        commit_add_modify_printer(
            &req,
            &mut out2,
            &ctx,
            "cls_existing",
            None,
            None,
            PreparedPpd {
                raw_ppd: None,
                patches: Vec::new(),
            },
        );
        assert_eq!(out2.response.code, status::ERROR_NOT_POSSIBLE);

        // commit_create_local_printer collision re-check when name already exists.
        let mut out3 = DispatchOutcome::new(IppMessage::new(0));
        commit_create_local_printer(
            &mut out3,
            &ctx,
            "cls_existing",
            Printer::new("cls_existing", "ipp://x/ipp"),
            PreparedPpd {
                raw_ppd: None,
                patches: Vec::new(),
            },
        );
        assert_eq!(out3.response.code, status::ERROR_NOT_POSSIBLE);
    }
}
