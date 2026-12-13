//! IPP job and document operations:
//! `Validate-Job`, `Print-Job`, `Print-URI`, `Create-Job`, `Send-Document`,
//! `Send-URI`, `Get-Jobs`, `Get-Job-Attributes`, `Cancel-Job`,
//! `Cancel-Current-Job`, `Cancel-Jobs`, `Cancel-My-Jobs`, `Purge-Jobs`,
//! `Hold-Job`, `Release-Job`, `Restart-Job`, `Reprocess-Job`, `Resubmit-Job`,
//! `Suspend-Current-Job`, `Resume-Job`, `Promote-Job`, `Schedule-Job-After`,
//! `Close-Job`, `Set-Job-Attributes`, `CUPS-Move-Job` (single + all),
//! `CUPS-Authenticate-Job`, `CUPS-Get-Document`, `Get-Documents`,
//! `Get-Document-Attributes`, `Cancel-Document`, `Set-Document-Attributes`.

#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_possible_wrap,
    clippy::too_many_lines,
    clippy::ref_option
)]

use ipp_codec::{ops::op, ops::status, tags, Attribute, IppMessage, Value};
use job::{Job, JobFile, JobState};
use printer::Printer;
use std::io::{Cursor, Read, Seek, SeekFrom};
use std::path::PathBuf;

use crate::common::{printer_supported_formats, requested_attrs, send_status, wants};
use crate::ctx::{Ctx, DispatchOutcome, DocumentInput};
use crate::dispatch::{attr_int, attr_text, is_all_printers_uri};
use crate::gzip::decompress_gzip;
use crate::ppd::{
    open_regular_nofollow, read_file_nofollow_bounded, stream_to_spool_path,
    stream_to_temp_spool_file,
};
use crate::security::{
    authorize_op, check_document_k_quota_locked, check_job_limits_and_quotas,
    check_job_limits_and_quotas_locked, check_job_page_limit_increase_locked,
    check_move_destination_quotas_locked, check_printer_user_allowed, enforce_printer_user_allowed,
    evaluate_op_decision, originating_user, should_redact_job_attr,
};
use crate::sub_ops::{
    commit_embedded_job_subscriptions, validate_embedded_job_subscriptions, PlannedSub,
};

/// Maximum documents allowed in a single multi-document job (`BUG-65`).
const MAX_DOCUMENTS_PER_JOB: usize = 1000;

/// Supported `number-up` values (matches `number-up-supported` in `common.rs`).
const SUPPORTED_NUMBER_UP: &[i64] = &[1, 2, 4, 6, 9, 16];

/// Supported `print-color-mode` keywords.
const SUPPORTED_PRINT_COLOR_MODE: &[&str] =
    &["auto", "color", "monochrome", "auto-monochrome", "bi-level"];

/// Supported `print-scaling` keywords.
const SUPPORTED_PRINT_SCALING: &[&str] = &["auto", "auto-fit", "fill", "fit", "none"];

/// Supported `multiple-document-handling` keywords.
const SUPPORTED_MULTI_DOC_HANDLING: &[&str] = &[
    "single-document",
    "separate-documents-uncollated-copies",
    "separate-documents-collated-copies",
    "single-document-new-sheet",
];

/// Settable job attributes accepted by `Set-Job-Attributes` and job creation.
const SETTABLE_JOB_ATTRS: &[&str] = &[
    "copies",
    "finishings",
    "ipp-attribute-fidelity",
    "job-hold-until",
    "job-name",
    "job-priority",
    "job-sheets",
    "media",
    "media-col",
    "multiple-document-handling",
    "number-up",
    "orientation-requested",
    "output-bin",
    "page-ranges",
    "print-color-mode",
    "print-quality",
    "print-scaling",
    "printer-resolution",
    "proof-print",
    "sides",
];

/// Supported `sides` keywords.
const SUPPORTED_SIDES: &[&str] = &["one-sided", "two-sided-long-edge", "two-sided-short-edge"];

/// Banner names stock CUPS ships in its `banners/` data dir (`cupsdFindBanner`
/// accepts these plus `none` even when no `Banners` dir is configured).
const STOCK_BANNERS: &[&str] = &[
    "classified",
    "confidential",
    "secret",
    "standard",
    "topsecret",
    "unclassified",
];

/// Is `v` a usable `job-sheets` value: `none`, a configured banner, a stock
/// CUPS banner — or, when a `Classification` is set, exactly that value
/// (CUPS forces `job-sheets` to the classification).
fn valid_job_sheet(ctx: &Ctx<'_>, v: &str) -> bool {
    if !ctx.classification.is_empty() {
        return v == ctx.classification;
    }
    v == "none" || STOCK_BANNERS.contains(&v) || ctx.banners.iter().any(|b| b == v)
}

/// Reject a `job-sheets` attribute whose values are not usable banners:
/// RFC 8011 §5.2.3 allows 1–2 values, each from `job-sheets-supported`.
/// A single value containing a comma (e.g. `"none,none"`) is one unknown
/// banner name, not two — stock CUPS rejects it the same way.
fn check_job_sheets(ctx: &Ctx<'_>, a: &Attribute) -> Result<(), (u16, String)> {
    let vals: Vec<String> = a
        .values
        .iter()
        .filter_map(|v| match v {
            Value::Keyword(t) | Value::Name(t) | Value::Text(t) => Some(t.as_str().into_owned()),
            _ => None,
        })
        .collect();
    if vals.is_empty() || vals.len() > 2 || vals.iter().any(|v| !valid_job_sheet(ctx, v)) {
        return Err((
            status::ERROR_BAD_REQUEST,
            format!("Bad job-sheets value \"{}\".", vals.join(",")),
        ));
    }
    Ok(())
}
const SUPPORTED_HOLD_UNTIL: &[&str] = &[
    "no-hold",
    "indefinite",
    "day-time",
    "evening",
    "night",
    "second-shift",
    "third-shift",
    "weekend",
];

/// Current Unix epoch seconds.
fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

/// Resolve a job-id from `job-id` operation attribute or trailing `job-uri` segment.
pub fn job_id(req: &IppMessage, uri_attr: Option<&Attribute>) -> Option<i32> {
    if let Some(a) = req.find(tags::OPERATION, "job-id") {
        if let Some(Value::Integer(i) | Value::Enum(i)) = a.values.first() {
            return Some(*i);
        }
    }
    uri_attr
        .and_then(attr_text)
        .filter(|u| u.contains("/jobs/"))
        .and_then(|u| u.rsplit('/').next().and_then(|s| s.parse().ok()))
}

fn hold_requested(attrs: &[Attribute]) -> Option<String> {
    attrs
        .iter()
        .find(|a| a.name.as_str() == "job-hold-until")
        .and_then(|a| a.text().map(std::borrow::Cow::into_owned))
        .filter(|v| v != "no-hold")
}

fn printer_holds_new_jobs(p: &Printer) -> bool {
    p.options
        .iter()
        .any(|(k, v)| k == "hold-new-jobs" && v == "true")
}

fn format_supported(p: &Printer, ctx: &Ctx<'_>, fmt: &str) -> bool {
    if fmt.eq_ignore_ascii_case("application/octet-stream") {
        return true;
    }
    if printer_supported_formats(p, ctx)
        .iter()
        .any(|f| f.eq_ignore_ascii_case(fmt))
    {
        return true;
    }
    if ctx.mime.get(fmt).is_some() {
        return true;
    }
    false
}

/// Validate `compression` operation attribute (`none` or `gzip`) BEFORE
/// performing remote URI fetches or spool disk I/O (`BUG-30`).
fn validate_compression(req: &IppMessage) -> Result<String, (u16, String)> {
    let comp = req
        .find(tags::OPERATION, "compression")
        .and_then(attr_text)
        .unwrap_or_else(|| "none".into());
    if comp.eq_ignore_ascii_case("none") || comp.eq_ignore_ascii_case("gzip") {
        Ok(comp)
    } else {
        Err((
            status::ERROR_COMPRESSION_NOT_SUPPORTED,
            format!("Unsupported compression \"{comp}\"."),
        ))
    }
}

/// Read a bounded [`DocumentInput`] into memory for gzip decompression (`BUG-22`).
fn read_document_input_bounded(
    doc: DocumentInput<'_>,
    max_bytes: usize,
) -> Result<Vec<u8>, (u16, String)> {
    if doc.len() > max_bytes as u64 {
        return Err((
            status::ERROR_COMPRESSION_ERROR,
            format!("Compressed payload exceeds limit of {max_bytes} bytes."),
        ));
    }
    match doc {
        DocumentInput::Bytes(b) => Ok(b.to_vec()),
        DocumentInput::File {
            mut file,
            offset,
            len,
        } => {
            file.seek(SeekFrom::Start(offset))
                .map_err(|e| (status::ERROR_INTERNAL, format!("spool seek: {e}")))?;
            let cap = usize::try_from(len).unwrap_or(max_bytes).min(max_bytes);
            let mut buf = Vec::with_capacity(cap);
            file.take(len)
                .read_to_end(&mut buf)
                .map_err(|e| (status::ERROR_INTERNAL, format!("spool read: {e}")))?;
            if buf.len() > max_bytes {
                return Err((
                    status::ERROR_COMPRESSION_ERROR,
                    format!("Compressed payload exceeds limit of {max_bytes} bytes."),
                ));
            }
            Ok(buf)
        }
    }
}

/// Stream a [`DocumentInput`] (decompressing gzip if requested) into a `0600`
/// temp spool file under `ctx.request_root` OUTSIDE `ctx.jobs_write()`
/// (`BUG-22`, `BUG-30`, `BUG-64`).
fn spool_document_input_to_temp(
    req: &IppMessage,
    doc: DocumentInput<'_>,
    ctx: &Ctx<'_>,
    prefix: &str,
) -> Result<(PathBuf, u64), (u16, String)> {
    let comp = validate_compression(req)?;
    if comp.eq_ignore_ascii_case("none") {
        let spooled = match doc {
            DocumentInput::Bytes(b) => {
                let mut cursor = Cursor::new(b);
                stream_to_temp_spool_file(&ctx.request_root, prefix, &mut cursor, None)
            }
            DocumentInput::File {
                mut file,
                offset,
                len,
            } => {
                file.seek(SeekFrom::Start(offset))
                    .map_err(|e| (status::ERROR_INTERNAL, format!("spool seek: {e}")))?;
                let mut limited = file.take(len);
                stream_to_temp_spool_file(&ctx.request_root, prefix, &mut limited, None)
            }
        };
        return spooled.map_err(|e| (status::ERROR_INTERNAL, format!("spool write: {e}")));
    }
    // `compression=gzip`
    let compressed = read_document_input_bounded(doc, ctx.max_decompressed_size)?;
    let decompressed = decompress_gzip(&compressed, ctx.max_decompressed_size).map_err(|e| {
        (
            status::ERROR_COMPRESSION_ERROR,
            format!("gzip decompression failed: {e}"),
        )
    })?;
    let mut cursor = Cursor::new(decompressed.as_slice());
    stream_to_temp_spool_file(&ctx.request_root, prefix, &mut cursor, None)
        .map_err(|e| (status::ERROR_INTERNAL, format!("spool write: {e}")))
}

/// Securely resolve `document-uri` for `Print-URI` and `Send-URI`.
///
/// Strictly forbids `file://` local reads (never invokes `std::fs::read`!).
/// Delegates non-`file:` network URIs to `ctx.on_fetch_uri` if configured,
/// otherwise returns `ERROR_URI_SCHEME`.
fn fetch_document_uri(req: &IppMessage, ctx: &Ctx<'_>) -> Result<(Vec<u8>, String), (u16, String)> {
    let Some(doc_uri) = req
        .find(tags::OPERATION, "document-uri")
        .and_then(attr_text)
    else {
        return Err((
            status::ERROR_BAD_REQUEST,
            "Missing \"document-uri\".".into(),
        ));
    };
    let lower = doc_uri.to_ascii_lowercase();
    if lower.starts_with("file:") {
        ctx.audit(
            op::name(req.code),
            Some(&doc_uri),
            "denied",
            "local file:// document-uri blocked",
        );
        return Err((
            status::ERROR_FORBIDDEN,
            "Local file:// document-uri is not permitted.".into(),
        ));
    }
    let Some((scheme, _)) = doc_uri.split_once("://") else {
        return Err((
            status::ERROR_BAD_REQUEST,
            format!("Malformed document-uri \"{doc_uri}\"."),
        ));
    };
    if !matches!(
        scheme.to_ascii_lowercase().as_str(),
        "http" | "https" | "ipp" | "ipps" | "ftp"
    ) {
        return Err((
            status::ERROR_URI_SCHEME,
            format!("document-uri scheme \"{scheme}\" not supported."),
        ));
    }
    let Some(fetcher) = &ctx.on_fetch_uri else {
        return Err((
            status::ERROR_URI_SCHEME,
            "document-uri scheme not supported.".into(),
        ));
    };
    let bytes = fetcher(&doc_uri)
        .map_err(|e| (status::ERROR_DOCUMENT_ACCESS, format!("document-uri: {e}")))?;
    let name = doc_uri
        .split('?')
        .next()
        .unwrap_or(&doc_uri)
        .rsplit('/')
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or("document")
        .to_string();
    Ok((bytes, name))
}

/// Sniff MIME type from spooled data when client declared `application/octet-stream`.
fn sniff(mime: &mime_db::MimeDb, path: &std::path::Path, declared: &str) -> String {
    if declared != "application/octet-stream" {
        return declared.into();
    }
    let head = read_file_nofollow_bounded(path, 8192).unwrap_or_default();
    mime.detect(path.to_str().unwrap_or(""), &head)
        .map_or_else(|| declared.into(), mime_db::Type::name)
}

/// Allowlist of job-template attributes promoted into `job.options`
/// (forwarded to filters/backends via `argv[5]`). Strictly excludes unknown
/// attributes, credential/auth fields (`job-password`, `auth-info`), request
/// directives (`ipp-attribute-fidelity`), and fields already passed out-of-band
/// (`job-name`).
const JOB_OPTION_ALLOWLIST: &[&str] = &[
    "copies",
    "finishings",
    "job-hold-until",
    "job-priority",
    "job-sheets",
    "media",
    "multiple-document-handling",
    "number-up",
    "orientation-requested",
    "output-bin",
    "print-color-mode",
    "print-quality",
    "print-scaling",
    "proof-print",
    "sides",
];

/// True when a JOB-group attribute is supported and safe to persist in `job.attrs`.
fn is_supported_persisted_job_attr(name: &str) -> bool {
    name != "ipp-attribute-fidelity" && SETTABLE_JOB_ATTRS.contains(&name)
}

/// Collect JOB-group attributes from `req`, keeping only supported attributes.
fn collect_supported_job_attrs(req: &IppMessage) -> Vec<Attribute> {
    req.groups
        .iter()
        .filter(|g| g.tag == tags::JOB)
        .flat_map(|g| g.attributes.iter())
        .filter(|a| is_supported_persisted_job_attr(a.name.as_str().as_ref()))
        .cloned()
        .collect()
}

/// Extract allowlisted job-template options into `BTreeMap<String, String>`
/// for persistence and filter `argv[5]` forwarding.
fn extract_job_options(attrs: &[Attribute]) -> std::collections::BTreeMap<String, String> {
    let mut opts = std::collections::BTreeMap::new();
    for a in attrs {
        let name = a.name.as_str();
        if !JOB_OPTION_ALLOWLIST.contains(&name.as_ref()) {
            continue;
        }
        if let Some(t) = a.text() {
            opts.insert(name.into_owned(), t.into_owned());
        } else if let Some(i) = a.int() {
            opts.insert(name.into_owned(), i.to_string());
        }
    }
    opts
}

/// Return `true` if `s` is a valid PWG 5100.2 `output-bin` keyword.
fn valid_output_bin(s: &str) -> bool {
    if s.is_empty() || s.len() > 127 || s.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return false;
    }
    if matches!(
        s,
        "top"
            | "middle"
            | "bottom"
            | "side"
            | "left"
            | "right"
            | "center"
            | "rear"
            | "face-up"
            | "face-down"
            | "large-capacity"
            | "my-mailbox"
    ) {
        return true;
    }
    for prefix in ["stacker-", "mailbox-", "tray-"] {
        if let Some(tail) = s.strip_prefix(prefix) {
            return !tail.is_empty() && tail.bytes().all(|b| b.is_ascii_alphanumeric());
        }
    }
    false
}

/// Validate job attributes (every entry in [`SETTABLE_JOB_ATTRS`] plus unknown
/// attributes with `ipp-attribute-fidelity`, `BUG-109`).
/// Returns `Ok(had_unsupported_ignored)` or `Err((status, msg, unsupported_attrs))`.
fn validate_job_attrs(
    req: &IppMessage,
    ctx: &Ctx<'_>,
) -> Result<Vec<Attribute>, (u16, String, Vec<Attribute>)> {
    let fidelity = req
        .find(tags::OPERATION, "ipp-attribute-fidelity")
        .is_some_and(|a| matches!(a.first(), Some(Value::Boolean(true))));

    let mut unsupported = Vec::new();

    for g in &req.groups {
        if g.tag != tags::JOB {
            continue;
        }
        for a in &g.attributes {
            let name = a.name.as_str();
            match name.as_ref() {
                "copies" => {
                    let c = attr_int(a).unwrap_or(0);
                    if a.values.len() != 1
                        || c < 1
                        || (ctx.max_copies > 0 && c > i64::from(ctx.max_copies))
                    {
                        unsupported.push(a.clone());
                        return Err((
                            status::ERROR_ATTRIBUTES_OR_VALUES,
                            format!("Bad copies value {c}."),
                            unsupported,
                        ));
                    }
                }
                "job-priority" => {
                    let pr = attr_int(a).unwrap_or(0);
                    if a.values.len() != 1 || !(1..=100).contains(&pr) {
                        unsupported.push(a.clone());
                        return Err((
                            status::ERROR_ATTRIBUTES_OR_VALUES,
                            format!("Bad job-priority value {pr}."),
                            unsupported,
                        ));
                    }
                }
                "orientation-requested" => {
                    let o = attr_int(a).unwrap_or(0);
                    if a.values.len() != 1 || !(3..=6).contains(&o) {
                        unsupported.push(a.clone());
                        return Err((
                            status::ERROR_ATTRIBUTES_OR_VALUES,
                            format!("Bad orientation-requested value {o}."),
                            unsupported,
                        ));
                    }
                }
                "sides" => {
                    let s = attr_text(a).unwrap_or_default();
                    if a.values.len() != 1 || !SUPPORTED_SIDES.contains(&s.as_str()) {
                        unsupported.push(a.clone());
                        return Err((
                            status::ERROR_ATTRIBUTES_OR_VALUES,
                            format!("Unsupported sides value \"{s}\"."),
                            unsupported,
                        ));
                    }
                }
                "job-sheets" => {
                    if let Err((code, msg)) = check_job_sheets(ctx, a) {
                        unsupported.push(a.clone());
                        return Err((code, msg, unsupported));
                    }
                }
                "job-hold-until" => {
                    let h = attr_text(a).unwrap_or_default();
                    if a.values.len() != 1 || !SUPPORTED_HOLD_UNTIL.contains(&h.as_str()) {
                        unsupported.push(a.clone());
                        return Err((
                            status::ERROR_ATTRIBUTES_OR_VALUES,
                            format!("Unsupported job-hold-until value \"{h}\"."),
                            unsupported,
                        ));
                    }
                }
                "job-name" => {
                    let ok = a.values.len() == 1
                        && matches!(
                            a.first(),
                            Some(
                                Value::Name(t)
                                    | Value::Text(t)
                                    | Value::NameWithLanguage { text: t, .. }
                                    | Value::TextWithLanguage { text: t, .. }
                            ) if !t.as_bytes().iter().any(|&b| b < 0x20 || b == 0x7f)
                        );
                    if !ok {
                        unsupported.push(a.clone());
                        return Err((
                            status::ERROR_ATTRIBUTES_OR_VALUES,
                            "Bad job-name value.".into(),
                            unsupported,
                        ));
                    }
                }
                "ipp-attribute-fidelity" => {
                    if a.values.len() != 1 || !matches!(a.first(), Some(Value::Boolean(_))) {
                        unsupported.push(a.clone());
                        return Err((
                            status::ERROR_ATTRIBUTES_OR_VALUES,
                            "Bad ipp-attribute-fidelity value.".into(),
                            unsupported,
                        ));
                    }
                }
                "number-up" => {
                    let n = attr_int(a).unwrap_or(0);
                    if a.values.len() != 1 || !SUPPORTED_NUMBER_UP.contains(&n) {
                        unsupported.push(a.clone());
                        return Err((
                            status::ERROR_ATTRIBUTES_OR_VALUES,
                            format!("Unsupported number-up value {n}."),
                            unsupported,
                        ));
                    }
                }
                "print-quality" => {
                    let q = attr_int(a).unwrap_or(0);
                    if a.values.len() != 1 || !(3..=5).contains(&q) {
                        unsupported.push(a.clone());
                        return Err((
                            status::ERROR_ATTRIBUTES_OR_VALUES,
                            format!("Unsupported print-quality value {q}."),
                            unsupported,
                        ));
                    }
                }
                "print-color-mode" => {
                    let cm = attr_text(a).unwrap_or_default();
                    if a.values.len() != 1 || !SUPPORTED_PRINT_COLOR_MODE.contains(&cm.as_str()) {
                        unsupported.push(a.clone());
                        return Err((
                            status::ERROR_ATTRIBUTES_OR_VALUES,
                            format!("Unsupported print-color-mode value \"{cm}\"."),
                            unsupported,
                        ));
                    }
                }
                "print-scaling" => {
                    let sc = attr_text(a).unwrap_or_default();
                    if a.values.len() != 1 || !SUPPORTED_PRINT_SCALING.contains(&sc.as_str()) {
                        unsupported.push(a.clone());
                        return Err((
                            status::ERROR_ATTRIBUTES_OR_VALUES,
                            format!("Unsupported print-scaling value \"{sc}\"."),
                            unsupported,
                        ));
                    }
                }
                "output-bin" => {
                    let bin = attr_text(a).unwrap_or_default();
                    if a.values.len() != 1 || !valid_output_bin(&bin) {
                        unsupported.push(a.clone());
                        return Err((
                            status::ERROR_ATTRIBUTES_OR_VALUES,
                            format!("Unsupported output-bin value \"{bin}\"."),
                            unsupported,
                        ));
                    }
                }
                "finishings" => {
                    let ok = !a.values.is_empty()
                        && a.values.iter().all(|v| {
                            matches!(v, Value::Enum(e) | Value::Integer(e) if (3..=101).contains(e))
                        });
                    if !ok {
                        unsupported.push(a.clone());
                        return Err((
                            status::ERROR_ATTRIBUTES_OR_VALUES,
                            "Unsupported finishings value.".into(),
                            unsupported,
                        ));
                    }
                }
                "media" => {
                    let ok = a.values.len() == 1
                        && matches!(
                            a.first(),
                            Some(
                                Value::Keyword(t)
                                    | Value::Name(t)
                                    | Value::NameWithLanguage { text: t, .. }
                            ) if !t.is_empty()
                                && t.as_bytes().len() <= 255
                                && !t.as_bytes().iter().any(|&b| b <= 0x20 || b == 0x7f)
                        );
                    if !ok {
                        unsupported.push(a.clone());
                        return Err((
                            status::ERROR_ATTRIBUTES_OR_VALUES,
                            "Bad media value.".into(),
                            unsupported,
                        ));
                    }
                }
                "media-col" => {
                    let ok = !a.values.is_empty()
                        && a.values
                            .iter()
                            .all(|v| matches!(v, Value::Collection(m) if !m.is_empty()));
                    if !ok {
                        unsupported.push(a.clone());
                        return Err((
                            status::ERROR_ATTRIBUTES_OR_VALUES,
                            "Bad media-col value.".into(),
                            unsupported,
                        ));
                    }
                }
                "multiple-document-handling" => {
                    let mdh = attr_text(a).unwrap_or_default();
                    if a.values.len() != 1 || !SUPPORTED_MULTI_DOC_HANDLING.contains(&mdh.as_str())
                    {
                        unsupported.push(a.clone());
                        return Err((
                            status::ERROR_ATTRIBUTES_OR_VALUES,
                            format!("Unsupported multiple-document-handling value \"{mdh}\"."),
                            unsupported,
                        ));
                    }
                }
                "page-ranges" => {
                    let ok = !a.values.is_empty()
                        && a.values.iter().all(|v| {
                            matches!(v, Value::Range { low, high } if *low >= 1 && *high >= *low)
                        });
                    if !ok {
                        unsupported.push(a.clone());
                        return Err((
                            status::ERROR_ATTRIBUTES_OR_VALUES,
                            "Bad page-ranges value.".into(),
                            unsupported,
                        ));
                    }
                }
                "printer-resolution" => {
                    let ok = a.values.len() == 1
                        && matches!(
                            a.first(),
                            Some(Value::Resolution { x, y, units })
                                if *x > 0 && *y > 0 && matches!(units, 3 | 4)
                        );
                    if !ok {
                        unsupported.push(a.clone());
                        return Err((
                            status::ERROR_ATTRIBUTES_OR_VALUES,
                            "Bad printer-resolution value.".into(),
                            unsupported,
                        ));
                    }
                }
                "proof-print" => {
                    let ok = a.values.len() == 1
                        && matches!(a.first(), Some(Value::Collection(_) | Value::Boolean(_)));
                    if !ok {
                        unsupported.push(a.clone());
                        return Err((
                            status::ERROR_ATTRIBUTES_OR_VALUES,
                            "Bad proof-print value.".into(),
                            unsupported,
                        ));
                    }
                }
                other => {
                    unsupported.push(Attribute::new(
                        other,
                        tags::UNSUPPORTED,
                        vec![Value::Unsupported],
                    ));
                }
            }
        }
    }

    // Also validate `job-sheets` if passed in OPERATION group (ipptool
    // puts job-template attributes there in test/4.3-job-ops.test).
    if let Some(a) = req.find(tags::OPERATION, "job-sheets") {
        if let Err((code, msg)) = check_job_sheets(ctx, a) {
            unsupported.push(a.clone());
            return Err((code, msg, unsupported));
        }
    }

    // Also validate `copies` if passed in OPERATION group.
    if let Some(a) = req.find(tags::OPERATION, "copies") {
        let c = attr_int(a).unwrap_or(0);
        if c < 1 || (ctx.max_copies > 0 && c > i64::from(ctx.max_copies)) {
            unsupported.push(a.clone());
            return Err((
                status::ERROR_ATTRIBUTES_OR_VALUES,
                format!("Bad copies value {c}."),
                unsupported,
            ));
        }
    }

    if fidelity && !unsupported.is_empty() {
        return Err((
            status::ERROR_ATTRIBUTES_OR_VALUES,
            "Unsupported job attributes with ipp-attribute-fidelity=true.".into(),
            unsupported,
        ));
    }
    Ok(unsupported)
}

/// Emit a FRESH `tags::JOB` group per job (`cupsdCopyJob`), enforcing
/// `JobPrivateValues` / `JobPrivateAccess` and emitting real RFC 4122 `job-uuid`.
pub fn add_job_group(
    resp: &mut IppMessage,
    job: &Job,
    ctx: &Ctx<'_>,
    ra: &Option<Vec<String>>,
    policy: &str,
) {
    let g = resp.new_group_mut(tags::JOB);
    let mut add_vals = |name: &str, tag: u8, vals: Vec<Value>| {
        if wants(ra, name) && !should_redact_job_attr(ctx, policy, &job.username, name) {
            g.attributes.push(Attribute::new(name, tag, vals));
        }
    };

    let scheme = if ctx.is_encrypted { "ipps" } else { "ipp" };
    let web_scheme = if ctx.is_encrypted { "https" } else { "http" };

    add_vals("job-id", tags::INTEGER, vec![Value::Integer(job.id)]);
    add_vals(
        "job-uri",
        tags::URI,
        vec![Value::Uri(
            format!("{scheme}://{}:{}/jobs/{}", ctx.hostname, ctx.port, job.id).into(),
        )],
    );
    add_vals(
        "job-printer-uri",
        tags::URI,
        vec![Value::Uri(
            format!(
                "{scheme}://{}:{}/printers/{}",
                ctx.hostname, ctx.port, job.dest
            )
            .into(),
        )],
    );
    add_vals("job-state", tags::ENUM, vec![Value::Enum(job.state as i32)]);
    let reason_vals: Vec<Value> = if job.reasons.is_empty() {
        vec![Value::Keyword("none".into())]
    } else {
        job.reasons
            .iter()
            .map(|r| Value::Keyword(r.as_str().into()))
            .collect()
    };
    add_vals("job-state-reasons", tags::KEYWORD, reason_vals);
    add_vals(
        "job-originating-user-name",
        tags::NAME,
        vec![Value::Name(job.username.clone().into())],
    );
    // BUG-68: Emit persisted submitting host, never the querying client IP.
    let orig_host = if job.originating_host.is_empty() {
        "localhost"
    } else {
        job.originating_host.as_str()
    };
    add_vals(
        "job-originating-host-name",
        tags::NAME,
        vec![Value::Name(orig_host.into())],
    );
    add_vals(
        "job-name",
        tags::NAME,
        vec![Value::Name(job.title.clone().into())],
    );
    add_vals(
        "job-state-message",
        tags::TEXT,
        vec![Value::Text("".into())],
    );
    add_vals(
        "job-priority",
        tags::INTEGER,
        vec![Value::Integer(job.priority)],
    );
    add_vals("copies", tags::INTEGER, vec![Value::Integer(job.copies)]);
    add_vals(
        "document-format",
        tags::MIMETYPE,
        vec![Value::MimeMediaType(job.format.clone().into())],
    );
    add_vals(
        "number-of-documents",
        tags::INTEGER,
        vec![Value::Integer(job.files.len() as i32)],
    );
    let k_octets: u64 = job.files.iter().map(|f| f.size).sum();
    add_vals(
        "job-k-octets",
        tags::INTEGER,
        vec![Value::Integer(k_octets.div_ceil(1024) as i32)],
    );
    add_vals(
        "job-more-info",
        tags::URI,
        vec![Value::Uri(
            format!(
                "{web_scheme}://{}:{}/jobs/{}",
                ctx.hostname, ctx.port, job.id
            )
            .into(),
        )],
    );
    // BUG-108: Relative IPP uptime timestamps avoid Y2038 i32 truncation.
    add_vals(
        "job-printer-up-time",
        tags::INTEGER,
        vec![Value::Integer(ctx.ipp_uptime_now())],
    );
    if job.state.is_final() {
        add_vals(
            "job-preserved",
            tags::BOOLEAN,
            vec![Value::Boolean(!job.files.is_empty())],
        );
    }
    if let Some(ref hold) = job.hold_until {
        add_vals(
            "job-hold-until",
            tags::KEYWORD,
            vec![Value::Keyword(hold.as_str().into())],
        );
    }
    add_vals(
        "time-at-creation",
        tags::INTEGER,
        vec![Value::Integer(ctx.ipp_time_at(job.created_at))],
    );
    if let Some(t) = job.processing_at {
        add_vals(
            "time-at-processing",
            tags::INTEGER,
            vec![Value::Integer(ctx.ipp_time_at(t))],
        );
    }
    if let Some(t) = job.completed_at {
        add_vals(
            "time-at-completed",
            tags::INTEGER,
            vec![Value::Integer(ctx.ipp_time_at(t))],
        );
    }
    add_vals(
        "job-uuid",
        tags::URI,
        vec![Value::Uri(job.job_uuid.as_str().into())],
    );
}

/// Resolve and authorize a destination for job submission/validation.
fn resolve_and_authorize_dest(
    ctx: &Ctx<'_>,
    outcome: &mut DispatchOutcome,
    uri_attr: Option<&Attribute>,
    op_code: u16,
) -> Option<Printer> {
    let Some(uri) = uri_attr.and_then(attr_text) else {
        send_status(
            &mut outcome.response,
            status::ERROR_BAD_REQUEST,
            "Missing \"printer-uri\" attribute.",
        );
        return None;
    };
    let printer = {
        let registry = ctx.reg();
        let Some((p, _)) = registry.validate_dest(&uri) else {
            drop(registry);
            let policy = ctx.effective_policy_for_dest(None);
            if !authorize_op(ctx, outcome, &policy, op_code, None, Some(&uri)) {
                return None;
            }
            send_status(
                &mut outcome.response,
                status::ERROR_NOT_FOUND,
                "The printer or class does not exist.",
            );
            return None;
        };
        p.clone()
    };
    let policy = ctx.effective_policy_name(Some(&printer)).to_string();
    if !authorize_op(ctx, outcome, &policy, op_code, None, Some(&printer.name)) {
        return None;
    }
    Some(printer)
}

/// `Validate-Job` (0x0004) — full validation: authorization, accepting queue,
/// `AllowUser`/`DenyUser`, format, compression, copies/priority/options,
/// `MaxJobs*`, quotas, and `ipp-attribute-fidelity`.
pub fn validate_job(
    req: &IppMessage,
    outcome: &mut DispatchOutcome,
    ctx: &Ctx<'_>,
    uri_attr: Option<&Attribute>,
) {
    let Some(p) = resolve_and_authorize_dest(ctx, outcome, uri_attr, op::VALIDATE_JOB) else {
        return;
    };
    if !p.accepting {
        send_status(
            &mut outcome.response,
            status::ERROR_NOT_ACCEPTING_JOBS,
            "Destination is not accepting jobs.",
        );
        return;
    }
    if !enforce_printer_user_allowed(ctx, outcome, &p, op::VALIDATE_JOB) {
        return;
    }
    let user = originating_user(req, ctx);
    if let Some(fmt) = req
        .find(tags::OPERATION, "document-format")
        .and_then(attr_text)
    {
        if !format_supported(&p, ctx, &fmt) {
            send_status(
                &mut outcome.response,
                status::ERROR_DOCUMENT_FORMAT_NOT_SUPPORTED,
                format!("Unsupported document-format \"{fmt}\"."),
            );
            return;
        }
    }
    if let Some(comp) = req.find(tags::OPERATION, "compression").and_then(attr_text) {
        if !comp.eq_ignore_ascii_case("none") && !comp.eq_ignore_ascii_case("gzip") {
            send_status(
                &mut outcome.response,
                status::ERROR_COMPRESSION_NOT_SUPPORTED,
                format!("Unsupported compression \"{comp}\"."),
            );
            return;
        }
    }
    let ignored = match validate_job_attrs(req, ctx) {
        Ok(u) => u,
        Err((code, msg, unsup)) => {
            for a in unsup {
                outcome.response.push(tags::UNSUPPORTED_GROUP, a);
            }
            send_status(&mut outcome.response, code, msg);
            return;
        }
    };
    let copies = req
        .groups
        .iter()
        .find(|g| g.tag == tags::JOB)
        .and_then(|g| g.find("copies"))
        .or_else(|| req.find(tags::OPERATION, "copies"))
        .and_then(attr_int)
        .unwrap_or(1) as i32;
    if let Err((code, msg)) = check_job_limits_and_quotas(ctx, &p, &user, 0, copies) {
        send_status(&mut outcome.response, code, msg);
        return;
    }
    if ignored.is_empty() {
        outcome.response.code = status::OK;
    } else {
        for a in ignored {
            outcome.response.push(tags::UNSUPPORTED_GROUP, a);
        }
        outcome.response.code = status::OK_IGNORED_OR_SUBSTITUTED;
    }
}

/// `Get-Jobs` (0x000a) — supports all 11 `which-jobs` keywords, emits a fresh
/// `tags::JOB` group per job, and enforces `JobPrivateValues`.
pub fn get_jobs(
    req: &IppMessage,
    outcome: &mut DispatchOutcome,
    ctx: &Ctx<'_>,
    uri_attr: Option<&Attribute>,
) {
    let Some(uri) = uri_attr.and_then(attr_text) else {
        send_status(
            &mut outcome.response,
            status::ERROR_BAD_REQUEST,
            "Missing \"printer-uri\" attribute.",
        );
        return;
    };
    let is_job_uri = uri_attr.is_some_and(|a| a.name.as_str().eq_ignore_ascii_case("job-uri"));
    let only_job: Option<i32> = if is_job_uri {
        let Some(id) = uri
            .rsplit('/')
            .next()
            .filter(|_| uri.contains("/jobs/"))
            .and_then(|s| s.parse::<i32>().ok())
        else {
            send_status(
                &mut outcome.response,
                status::ERROR_BAD_REQUEST,
                "Bad \"job-uri\" attribute.",
            );
            return;
        };
        Some(id)
    } else {
        None
    };

    let all_printers = !is_job_uri && is_all_printers_uri(&uri);
    let only_job_dest = only_job.and_then(|id| ctx.jobs_read().get(id).map(|j| j.dest.clone()));

    let target_printer = if all_printers {
        let policy = ctx.effective_policy_for_dest(None);
        if !authorize_op(ctx, outcome, &policy, op::GET_JOBS, None, None) {
            return;
        }
        None
    } else {
        let registry = ctx.reg();
        let resolved = if let Some(ref jdest) = only_job_dest {
            registry.find(jdest)
        } else {
            registry.validate_dest(&uri).map(|(p, _)| p)
        };
        let Some(p) = resolved else {
            drop(registry);
            let policy = ctx.effective_policy_for_dest(None);
            if !authorize_op(ctx, outcome, &policy, op::GET_JOBS, None, Some(&uri)) {
                return;
            }
            send_status(
                &mut outcome.response,
                status::ERROR_NOT_FOUND,
                "The printer or class does not exist.",
            );
            return;
        };
        let printer = p.clone();
        let policy = ctx.effective_policy_name(Some(&printer)).to_string();
        drop(registry);
        if !authorize_op(
            ctx,
            outcome,
            &policy,
            op::GET_JOBS,
            None,
            Some(&printer.name),
        ) {
            return;
        }
        if !enforce_printer_user_allowed(ctx, outcome, &printer, op::GET_JOBS) {
            return;
        }
        Some(printer)
    };

    let which = req
        .find(tags::OPERATION, "which-jobs")
        .and_then(attr_text)
        .unwrap_or_else(|| "not-completed".into());
    if !matches!(
        which.as_str(),
        "not-completed"
            | "completed"
            | "all"
            | "aborted"
            | "canceled"
            | "pending"
            | "pending-held"
            | "processing"
            | "processing-stopped"
            | "fetchable"
            | "proof-print"
    ) {
        // BUG-29: Push to `UNSUPPORTED_GROUP` (0x05), not value tag `UNSUPPORTED` (0x10).
        outcome.response.push(
            tags::UNSUPPORTED_GROUP,
            Attribute::new(
                "which-jobs",
                tags::KEYWORD,
                vec![Value::Keyword(which.into())],
            ),
        );
        send_status(
            &mut outcome.response,
            status::ERROR_ATTRIBUTES_OR_VALUES,
            "Unsupported \"which-jobs\" value.",
        );
        return;
    }

    let limit = req
        .find(tags::OPERATION, "limit")
        .and_then(attr_int)
        .filter(|l| *l > 0)
        .map_or(usize::MAX, |l| l as usize);
    let my_jobs = req
        .find(tags::OPERATION, "my-jobs")
        .is_some_and(|a| matches!(a.first(), Some(Value::Boolean(true))));
    let my_user = if my_jobs {
        Some(originating_user(req, ctx))
    } else {
        None
    };

    let ra = requested_attrs(req).or_else(|| Some(vec!["job-id".into(), "job-uri".into()]));

    let is_class = target_printer.as_ref().is_some_and(Printer::is_class);
    let class_members: Vec<String> = target_printer
        .as_ref()
        .filter(|p| p.is_class())
        .map(|p| p.members.clone())
        .unwrap_or_default();

    let candidates: Vec<Job> = {
        let jobs = ctx.jobs_read();
        let iter: Vec<&Job> = if all_printers {
            jobs.by_id.values().collect()
        } else {
            let target = target_printer.as_ref().map_or("", |p| p.name.as_str());
            jobs.by_id
                .values()
                .filter(|j| j.dest == target || class_members.iter().any(|m| m == &j.dest))
                .collect()
        };
        iter.into_iter()
            .filter(|j| {
                if only_job.is_some_and(|id| j.id != id) {
                    return false;
                }
                if let Some(ref u) = my_user {
                    if !j.username.eq_ignore_ascii_case(u) {
                        return false;
                    }
                }
                matches_which_jobs(j, &which)
            })
            .cloned()
            .collect()
    };

    // In `all_printers` mode and class mode, enforce each job's destination
    // `op_policy` and `AllowUser`/`DenyUser` ACL (`PO-02`, `PO-04`) so
    // per-printer policies and user ACLs cannot be bypassed via `Get-Jobs /`
    // or `Get-Jobs /classes/<name>`.
    let matched: Vec<Job> = if all_printers || is_class {
        candidates
            .into_iter()
            .filter(|j| {
                let dest_printer = ctx.reg().find(&j.dest).cloned();
                let policy = ctx.effective_policy_name(dest_printer.as_ref()).to_string();
                if evaluate_op_decision(ctx, &policy, op::GET_JOBS, Some(&j.username))
                    != authz::AccessDecision::Allowed
                {
                    return false;
                }
                dest_printer
                    .as_ref()
                    .is_none_or(|dp| check_printer_user_allowed(ctx, dp))
            })
            .take(limit)
            .collect()
    } else {
        candidates.into_iter().take(limit).collect()
    };

    outcome.response.code = status::OK;
    for j in &matched {
        let policy = ctx.effective_policy_for_dest(Some(&j.dest));
        add_job_group(&mut outcome.response, j, ctx, &ra, &policy);
    }
}

fn matches_which_jobs(j: &Job, which: &str) -> bool {
    match which {
        "completed" => j.state.is_final(),
        "all" => true,
        "aborted" => j.state == JobState::Aborted,
        "canceled" => j.state == JobState::Canceled,
        "pending" => j.state == JobState::Pending,
        "pending-held" => j.state == JobState::PendingHeld,
        "processing" => j.state == JobState::Processing,
        "processing-stopped" => j.state == JobState::ProcessingStopped,
        "fetchable" => {
            !j.state.is_final()
                && (!j.files.is_empty() || j.reasons.iter().any(|r| r == "job-fetchable"))
        }
        "proof-print" => {
            j.options.contains_key("proof-print") || j.attrs.iter().any(|a| a.name == "proof-print")
        }
        _ => !j.state.is_final(), // "not-completed"
    }
}

/// Pre-validated job metadata collected BEFORE fetching remote URIs,
/// decompressing gzip payloads, or writing spool files (`BUG-30`, `BUG-64`).
struct PreparedJobSubmission {
    user: String,
    format: String,
    ignored: Vec<Attribute>,
    job_group_attrs: Vec<Attribute>,
    copies: i32,
    priority: i32,
    planned_subs: Vec<PlannedSub>,
}

fn prevalidate_job_submission(
    req: &IppMessage,
    outcome: &mut DispatchOutcome,
    ctx: &Ctx<'_>,
    p: &Printer,
    known_uncompressed_bytes: u64,
) -> Option<PreparedJobSubmission> {
    if !p.accepting {
        send_status(
            &mut outcome.response,
            status::ERROR_NOT_ACCEPTING_JOBS,
            "Destination is not accepting jobs.",
        );
        return None;
    }
    if !enforce_printer_user_allowed(ctx, outcome, p, req.code) {
        return None;
    }
    let user = originating_user(req, ctx);
    let format = req
        .find(tags::OPERATION, "document-format")
        .and_then(attr_text)
        .unwrap_or_else(|| "application/octet-stream".into());
    if !format_supported(p, ctx, &format) {
        send_status(
            &mut outcome.response,
            status::ERROR_DOCUMENT_FORMAT_NOT_SUPPORTED,
            format!("Unsupported document-format \"{format}\"."),
        );
        return None;
    }
    if let Err((code, msg)) = validate_compression(req) {
        send_status(&mut outcome.response, code, msg);
        return None;
    }
    let ignored = match validate_job_attrs(req, ctx) {
        Ok(u) => u,
        Err((code, msg, unsup)) => {
            for a in unsup {
                outcome.response.push(tags::UNSUPPORTED_GROUP, a);
            }
            send_status(&mut outcome.response, code, msg);
            return None;
        }
    };
    let planned_subs = match validate_embedded_job_subscriptions(req) {
        Ok(s) => s,
        Err((code, msg)) => {
            send_status(&mut outcome.response, code, msg);
            return None;
        }
    };

    let job_group_attrs = collect_supported_job_attrs(req);
    let copies = job_group_attrs
        .iter()
        .find(|a| a.name == "copies")
        .or_else(|| req.find(tags::OPERATION, "copies"))
        .and_then(attr_int)
        .unwrap_or(1) as i32;
    let priority = job_group_attrs
        .iter()
        .find(|a| a.name == "job-priority")
        .and_then(attr_int)
        .unwrap_or(50)
        .clamp(1, 100) as i32;

    // Fast pre-check BEFORE fetching external URIs / decompressing / spooling.
    // Re-checked atomically under `ctx.jobs_write()` before insertion (`BUG-63`).
    if let Err((code, msg)) =
        check_job_limits_and_quotas(ctx, p, &user, known_uncompressed_bytes, copies)
    {
        send_status(&mut outcome.response, code, msg);
        return None;
    }

    Some(PreparedJobSubmission {
        user,
        format,
        ignored,
        job_group_attrs,
        copies,
        priority,
        planned_subs,
    })
}

/// Commit a pre-spooled document temp file (`tmp_path`, already written &
/// MIME-sniffed outside `jobs_write()`) into the job table atomically (`BUG-63`,
/// `BUG-64`). Always unlinks `tmp_path` or `data_path` on error.
#[allow(clippy::too_many_arguments)]
fn commit_spooled_job(
    req: &IppMessage,
    outcome: &mut DispatchOutcome,
    ctx: &Ctx<'_>,
    p: &Printer,
    prep: PreparedJobSubmission,
    tmp_path: &std::path::Path,
    written_bytes: u64,
    filetype: String,
    document_name: String,
) {
    let title = req
        .find(tags::OPERATION, "job-name")
        .and_then(attr_text)
        .or_else(|| {
            prep.job_group_attrs
                .iter()
                .find(|a| a.name == "job-name")
                .and_then(attr_text)
        })
        .or_else(|| {
            req.find(tags::OPERATION, "document-name")
                .and_then(attr_text)
        })
        .unwrap_or_else(|| document_name.clone());

    let doc_name = req
        .find(tags::OPERATION, "document-name")
        .and_then(attr_text)
        .unwrap_or(document_name);

    let (id, saved_job) = {
        let mut jobs = ctx.jobs_write();
        if let Err((code, msg)) = check_job_limits_and_quotas_locked(
            ctx,
            &jobs,
            p,
            &prep.user,
            written_bytes,
            prep.copies,
        ) {
            let _ = std::fs::remove_file(tmp_path);
            send_status(&mut outcome.response, code, msg);
            return;
        }
        let id = match jobs.try_alloc_id() {
            Ok(id) => id,
            Err(e) => {
                let _ = std::fs::remove_file(tmp_path);
                send_status(
                    &mut outcome.response,
                    status::ERROR_INTERNAL,
                    format!("cannot allocate job ID: {e}"),
                );
                return;
            }
        };
        let mut job = match Job::try_new(id, p.name.clone(), prep.user.clone()) {
            Ok(j) => j,
            Err(e) => {
                let _ = std::fs::remove_file(tmp_path);
                send_status(
                    &mut outcome.response,
                    status::ERROR_INTERNAL,
                    format!("cannot initialize job: {e}"),
                );
                return;
            }
        };
        job.originating_host = ctx.client_addr.to_string();
        job.title = title;
        job.copies = prep.copies;
        job.priority = prep.priority;
        job.format.clone_from(&prep.format);
        job.options = extract_job_options(&prep.job_group_attrs);
        job.attrs = prep.job_group_attrs;

        if let Some(hold) = hold_requested(&job.attrs) {
            job.state = JobState::PendingHeld;
            job.hold_until = Some(hold);
            job.reasons = vec!["job-hold-until-specified".into()];
        } else if printer_holds_new_jobs(p) {
            job.state = JobState::PendingHeld;
            job.hold_until = Some("indefinite".into());
            job.reasons = vec!["hold-new-jobs".into()];
        }

        let data_path = Job::data_path(&ctx.request_root, id, 1);
        if let Err(e) = std::fs::rename(tmp_path, &data_path) {
            let _ = std::fs::remove_file(tmp_path);
            send_status(
                &mut outcome.response,
                status::ERROR_INTERNAL,
                format!("spool commit: {e}"),
            );
            return;
        }
        job.files.push(JobFile {
            num: 1,
            filetype,
            size: written_bytes,
            name: doc_name,
            format: prep.format,
        });
        let saved = job.clone();
        if let Err(e) = jobs.add(&ctx.request_root, job) {
            let _ = std::fs::remove_file(&data_path);
            send_status(
                &mut outcome.response,
                status::ERROR_INTERNAL,
                format!("cannot save job: {e}"),
            );
            return;
        }
        (id, saved)
    };

    ctx.event_with_state(
        events::Event::JobCreated,
        Some(&p.name),
        Some(id),
        Some(saved_job.state as i32),
        Some(saved_job.title.clone()),
        format!("Job {id} created."),
    );
    ctx.audit(
        op::name(req.code),
        Some(&format!("job/{id}")),
        "allowed",
        format!(
            "printer={} user={} bytes={written_bytes}",
            p.name, prep.user
        ),
    );

    if prep.ignored.is_empty() {
        outcome.response.code = status::OK;
    } else {
        for a in prep.ignored {
            outcome.response.push(tags::UNSUPPORTED_GROUP, a);
        }
        outcome.response.code = status::OK_IGNORED_OR_SUBSTITUTED;
    }
    let policy = ctx.effective_policy_name(Some(p)).to_string();
    add_job_group(
        &mut outcome.response,
        &saved_job,
        ctx,
        &requested_attrs(req),
        &policy,
    );
    commit_embedded_job_subscriptions(prep.planned_subs, &mut outcome.response, ctx, id, &p.name);
}

/// `Print-Job` (0x0002) — validates queue/ACL/attrs BEFORE gzip decompression
/// and streams [`DocumentInput`] directly to spool outside `jobs_write()`
/// (`BUG-22`, `BUG-30`, `BUG-63`, `BUG-64`).
pub fn print_job(
    req: &IppMessage,
    outcome: &mut DispatchOutcome,
    ctx: &Ctx<'_>,
    uri_attr: Option<&Attribute>,
    doc: DocumentInput<'_>,
) {
    let Some(p) = resolve_and_authorize_dest(ctx, outcome, uri_attr, op::PRINT_JOB) else {
        return;
    };
    let is_gzip = req
        .find(tags::OPERATION, "compression")
        .and_then(attr_text)
        .is_some_and(|c| c.eq_ignore_ascii_case("gzip"));
    let precheck_bytes = if is_gzip { 0 } else { doc.len() };
    let Some(prep) = prevalidate_job_submission(req, outcome, ctx, &p, precheck_bytes) else {
        return;
    };
    let (tmp_path, written_bytes) = match spool_document_input_to_temp(req, doc, ctx, "print") {
        Ok(v) => v,
        Err((code, msg)) => {
            send_status(&mut outcome.response, code, msg);
            return;
        }
    };
    let filetype = sniff(ctx.mime, &tmp_path, &prep.format);
    let name = ctx.document_name.clone();
    commit_spooled_job(
        req,
        outcome,
        ctx,
        &p,
        prep,
        &tmp_path,
        written_bytes,
        filetype,
        name,
    );
}

/// `Print-URI` (0x0003) — validates queue/ACL/attrs BEFORE remote URI fetch or
/// gzip decompression (`BUG-30`, `BUG-63`, `BUG-64`) and forbids `file://`.
pub fn print_uri(
    req: &IppMessage,
    outcome: &mut DispatchOutcome,
    ctx: &Ctx<'_>,
    uri_attr: Option<&Attribute>,
) {
    let Some(p) = resolve_and_authorize_dest(ctx, outcome, uri_attr, op::PRINT_URI) else {
        return;
    };
    let Some(prep) = prevalidate_job_submission(req, outcome, ctx, &p, 0) else {
        return;
    };
    let (raw, name) = match fetch_document_uri(req, ctx) {
        Ok(v) => v,
        Err((code, msg)) => {
            send_status(&mut outcome.response, code, msg);
            return;
        }
    };
    let (tmp_path, written_bytes) =
        match spool_document_input_to_temp(req, DocumentInput::Bytes(&raw), ctx, "printuri") {
            Ok(v) => v,
            Err((code, msg)) => {
                send_status(&mut outcome.response, code, msg);
                return;
            }
        };
    let filetype = sniff(ctx.mime, &tmp_path, &prep.format);
    commit_spooled_job(
        req,
        outcome,
        ctx,
        &p,
        prep,
        &tmp_path,
        written_bytes,
        filetype,
        name,
    );
}

/// `Create-Job` (0x0005).
pub fn create_job(
    req: &IppMessage,
    outcome: &mut DispatchOutcome,
    ctx: &Ctx<'_>,
    uri_attr: Option<&Attribute>,
) {
    let Some(p) = resolve_and_authorize_dest(ctx, outcome, uri_attr, op::CREATE_JOB) else {
        return;
    };
    if !p.accepting {
        send_status(
            &mut outcome.response,
            status::ERROR_NOT_ACCEPTING_JOBS,
            "Destination is not accepting jobs.",
        );
        return;
    }
    if !enforce_printer_user_allowed(ctx, outcome, &p, op::CREATE_JOB) {
        return;
    }
    let user = originating_user(req, ctx);
    let ignored = match validate_job_attrs(req, ctx) {
        Ok(u) => u,
        Err((code, msg, unsup)) => {
            for a in unsup {
                outcome.response.push(tags::UNSUPPORTED_GROUP, a);
            }
            send_status(&mut outcome.response, code, msg);
            return;
        }
    };
    let planned_subs = match validate_embedded_job_subscriptions(req) {
        Ok(s) => s,
        Err((code, msg)) => {
            send_status(&mut outcome.response, code, msg);
            return;
        }
    };

    let job_group_attrs = collect_supported_job_attrs(req);

    let copies = job_group_attrs
        .iter()
        .find(|a| a.name == "copies")
        .or_else(|| req.find(tags::OPERATION, "copies"))
        .and_then(attr_int)
        .unwrap_or(1) as i32;
    let priority = job_group_attrs
        .iter()
        .find(|a| a.name == "job-priority")
        .and_then(attr_int)
        .unwrap_or(50)
        .clamp(1, 100) as i32;

    let (id, saved_job) = {
        let mut jobs = ctx.jobs_write();
        if let Err((code, msg)) =
            check_job_limits_and_quotas_locked(ctx, &jobs, &p, &user, 0, copies)
        {
            send_status(&mut outcome.response, code, msg);
            return;
        }
        let id = match jobs.try_alloc_id() {
            Ok(id) => id,
            Err(e) => {
                send_status(
                    &mut outcome.response,
                    status::ERROR_INTERNAL,
                    format!("cannot allocate job ID: {e}"),
                );
                return;
            }
        };
        let mut job = match Job::try_new(id, p.name.clone(), user.clone()) {
            Ok(j) => j,
            Err(e) => {
                send_status(
                    &mut outcome.response,
                    status::ERROR_INTERNAL,
                    format!("cannot initialize job: {e}"),
                );
                return;
            }
        };
        job.originating_host = ctx.client_addr.to_string();
        job.state = JobState::PendingHeld;
        job.reasons = vec!["job-data-insufficient".into()];
        job.copies = copies;
        job.priority = priority;
        job.title = req
            .find(tags::OPERATION, "job-name")
            .and_then(attr_text)
            .unwrap_or_default();
        job.hold_until = hold_requested(&job_group_attrs);
        job.options = extract_job_options(&job_group_attrs);
        job.attrs = job_group_attrs;

        let saved = job.clone();
        if let Err(e) = jobs.add(&ctx.request_root, job) {
            send_status(
                &mut outcome.response,
                status::ERROR_INTERNAL,
                format!("cannot save job: {e}"),
            );
            return;
        }
        (id, saved)
    };

    ctx.event_with_state(
        events::Event::JobCreated,
        Some(&p.name),
        Some(id),
        Some(saved_job.state as i32),
        Some(saved_job.title.clone()),
        format!("Job {id} created."),
    );
    ctx.audit(
        "Create-Job",
        Some(&format!("job/{id}")),
        "allowed",
        format!("printer={} user={user}", p.name),
    );
    outcome.response.code = if ignored.is_empty() {
        status::OK
    } else {
        for a in ignored {
            outcome.response.push(tags::UNSUPPORTED_GROUP, a);
        }
        status::OK_IGNORED_OR_SUBSTITUTED
    };
    let policy = ctx.effective_policy_name(Some(&p)).to_string();
    add_job_group(
        &mut outcome.response,
        &saved_job,
        ctx,
        &requested_attrs(req),
        &policy,
    );
    commit_embedded_job_subscriptions(planned_subs, &mut outcome.response, ctx, id, &p.name);
}

/// Apply final state transition when `last-document=true` on `Send-Document` /
/// `Send-URI`, preserving `cups-held-for-authentication` if already set.
fn finalize_job_on_last_document(job: &mut Job, printer_opt: Option<&Printer>) {
    job.reasons.retain(|r| r != "job-data-insufficient");
    let held_for_auth = job
        .reasons
        .iter()
        .any(|r| r == "cups-held-for-authentication");
    if held_for_auth {
        job.state = JobState::PendingHeld;
        if let Some(hold) = hold_requested(&job.attrs) {
            job.hold_until = Some(hold);
            if !job.reasons.iter().any(|r| r == "job-hold-until-specified") {
                job.reasons.push("job-hold-until-specified".into());
            }
        } else if printer_opt.is_some_and(printer_holds_new_jobs) {
            job.hold_until = Some("indefinite".into());
            if !job.reasons.iter().any(|r| r == "hold-new-jobs") {
                job.reasons.push("hold-new-jobs".into());
            }
        }
        return;
    }
    if let Some(hold) = hold_requested(&job.attrs) {
        job.state = JobState::PendingHeld;
        job.hold_until = Some(hold);
        job.reasons = vec!["job-hold-until-specified".into()];
    } else if printer_opt.is_some_and(printer_holds_new_jobs) {
        job.state = JobState::PendingHeld;
        job.hold_until = Some("indefinite".into());
        job.reasons = vec!["hold-new-jobs".into()];
    } else {
        job.state = JobState::Pending;
        job.reasons = vec!["none".into()];
    }
}

struct PreparedSendDoc {
    id: i32,
    owner: String,
    dest: String,
    policy: String,
    printer_opt: Option<Printer>,
    last: bool,
    files_len: usize,
    format: String,
    compression: String,
}

/// Validate job lookup, authorization, `AllowUser`/`DenyUser`, strict boolean
/// `last-document`, `open_for_docs`, format, compression, and per-job document
/// cap BEFORE remote URI fetch or decompression (`BUG-30`, `BUG-65`).
fn prevalidate_send_document(
    req: &IppMessage,
    outcome: &mut DispatchOutcome,
    ctx: &Ctx<'_>,
    uri_attr: Option<&Attribute>,
    op_code: u16,
) -> Option<PreparedSendDoc> {
    let Some(id) = job_id(req, uri_attr) else {
        send_status(
            &mut outcome.response,
            status::ERROR_NOT_FOUND,
            "Job not found.",
        );
        return None;
    };
    let job_meta = ctx.jobs_read().get(id).map(|j| {
        let open_for_docs = j.state == JobState::PendingHeld
            && j.reasons.iter().any(|r| r == "job-data-insufficient");
        (
            j.username.clone(),
            j.dest.clone(),
            j.state,
            open_for_docs,
            j.files.len(),
            j.format.clone(),
        )
    });
    let Some((owner, dest, state, open_for_docs, files_len, job_format)) = job_meta else {
        let policy = ctx.effective_policy_for_dest(None);
        if !authorize_op(ctx, outcome, &policy, op_code, None, None) {
            return None;
        }
        send_status(
            &mut outcome.response,
            status::ERROR_NOT_FOUND,
            "Job not found.",
        );
        return None;
    };
    let printer_opt = ctx.reg().find(&dest).cloned();
    let policy = ctx.effective_policy_name(printer_opt.as_ref()).to_string();
    if !authorize_op(
        ctx,
        outcome,
        &policy,
        op_code,
        Some(&owner),
        Some(&format!("job/{id}")),
    ) {
        return None;
    }
    if let Some(ref p) = printer_opt {
        if !enforce_printer_user_allowed(ctx, outcome, p, op_code) {
            return None;
        }
    }

    // BUG-65: Require `last-document` to be present with a single Boolean value.
    let Some(last_attr) = req.find(tags::OPERATION, "last-document") else {
        send_status(
            &mut outcome.response,
            status::ERROR_BAD_REQUEST,
            "Missing \"last-document\" attribute.",
        );
        return None;
    };
    let last = if let (1, Some(Value::Boolean(b))) = (last_attr.values.len(), last_attr.first()) {
        *b
    } else {
        send_status(
            &mut outcome.response,
            status::ERROR_BAD_REQUEST,
            "Bad \"last-document\" value (expected boolean).",
        );
        return None;
    };

    if state.is_final() || !open_for_docs {
        send_status(
            &mut outcome.response,
            status::ERROR_NOT_POSSIBLE,
            "Job is not accepting additional documents.",
        );
        return None;
    }

    let explicit_format = req
        .find(tags::OPERATION, "document-format")
        .and_then(attr_text);
    if let (Some(ref p), Some(ref fmt)) = (&printer_opt, &explicit_format) {
        if !format_supported(p, ctx, fmt) {
            send_status(
                &mut outcome.response,
                status::ERROR_DOCUMENT_FORMAT_NOT_SUPPORTED,
                format!("Unsupported document-format \"{fmt}\"."),
            );
            return None;
        }
    }
    let compression = match validate_compression(req) {
        Ok(c) => c,
        Err((code, msg)) => {
            send_status(&mut outcome.response, code, msg);
            return None;
        }
    };
    let format = explicit_format.unwrap_or(job_format);

    Some(PreparedSendDoc {
        id,
        owner,
        dest,
        policy,
        printer_opt,
        last,
        files_len,
        format,
        compression,
    })
}

/// Shared commit path for `Send-Document` (0x0006) and `Send-URI` (0x0007).
fn attach_document_input_to_job(
    req: &IppMessage,
    outcome: &mut DispatchOutcome,
    ctx: &Ctx<'_>,
    prep: PreparedSendDoc,
    doc: DocumentInput<'_>,
    fallback_name: String,
    allow_empty_finalizer: bool,
) {
    let id = prep.id;

    // BUG-65: RFC 8011 §4.3.1 empty `Send-Document(last-document=true)` on a
    // job that already has documents finalizes the job without creating a bogus
    // 0-byte spool file.
    if allow_empty_finalizer
        && prep.last
        && doc.is_empty()
        && prep.files_len > 0
        && prep.compression.eq_ignore_ascii_case("none")
    {
        let saved_job = {
            let mut jobs = ctx.jobs_write();
            let Some(job) = jobs.get_mut(id) else {
                send_status(
                    &mut outcome.response,
                    status::ERROR_NOT_FOUND,
                    "Job not found.",
                );
                return;
            };
            if job.state != JobState::PendingHeld
                || !job.reasons.iter().any(|r| r == "job-data-insufficient")
                || job.files.is_empty()
            {
                send_status(
                    &mut outcome.response,
                    status::ERROR_NOT_POSSIBLE,
                    "Job is not accepting additional documents.",
                );
                return;
            }
            finalize_job_on_last_document(job, prep.printer_opt.as_ref());
            if let Err(e) = job.save(&ctx.request_root) {
                ctx.report_persist_error(&format!("c{:05}", job.id), &e);
            }
            job.clone()
        };
        ctx.event_with_state(
            events::Event::JobStateChanged,
            Some(&prep.dest),
            Some(id),
            Some(saved_job.state as i32),
            Some(saved_job.title.clone()),
            format!("Job {id} finalized."),
        );
        outcome.response.code = status::OK;
        add_job_group(
            &mut outcome.response,
            &saved_job,
            ctx,
            &requested_attrs(req),
            &prep.policy,
        );
        return;
    }

    if prep.files_len >= MAX_DOCUMENTS_PER_JOB {
        send_status(
            &mut outcome.response,
            status::ERROR_NOT_POSSIBLE,
            format!("Job already has the maximum of {MAX_DOCUMENTS_PER_JOB} documents."),
        );
        return;
    }

    // Stream/decompress to a 0600 temp spool file and sniff MIME OUTSIDE `jobs_write()` (`BUG-64`).
    let (tmp_path, written_bytes) = match spool_document_input_to_temp(req, doc, ctx, "senddoc") {
        Ok(v) => v,
        Err((code, msg)) => {
            send_status(&mut outcome.response, code, msg);
            return;
        }
    };
    let filetype = sniff(ctx.mime, &tmp_path, &prep.format);
    let doc_name = req
        .find(tags::OPERATION, "document-name")
        .and_then(attr_text)
        .unwrap_or(fallback_name);

    let (num, saved_job) = {
        let mut jobs = ctx.jobs_write();
        if let Some(ref p) = prep.printer_opt {
            if let Err((code, msg)) =
                check_document_k_quota_locked(&jobs, p, &prep.owner, written_bytes)
            {
                let _ = std::fs::remove_file(&tmp_path);
                send_status(&mut outcome.response, code, msg);
                return;
            }
        }
        let Some(job) = jobs.get_mut(id) else {
            let _ = std::fs::remove_file(&tmp_path);
            send_status(
                &mut outcome.response,
                status::ERROR_NOT_FOUND,
                "Job not found.",
            );
            return;
        };
        if job.state != JobState::PendingHeld
            || !job.reasons.iter().any(|r| r == "job-data-insufficient")
        {
            let _ = std::fs::remove_file(&tmp_path);
            send_status(
                &mut outcome.response,
                status::ERROR_NOT_POSSIBLE,
                "Job is not accepting additional documents.",
            );
            return;
        }
        if job.files.len() >= MAX_DOCUMENTS_PER_JOB {
            let _ = std::fs::remove_file(&tmp_path);
            send_status(
                &mut outcome.response,
                status::ERROR_NOT_POSSIBLE,
                format!("Job already has the maximum of {MAX_DOCUMENTS_PER_JOB} documents."),
            );
            return;
        }
        let Some(num) = job
            .files
            .iter()
            .map(|f| f.num)
            .max()
            .unwrap_or(0)
            .checked_add(1)
        else {
            let _ = std::fs::remove_file(&tmp_path);
            send_status(
                &mut outcome.response,
                status::ERROR_NOT_POSSIBLE,
                "Document number limit reached.",
            );
            return;
        };
        let data_path = Job::data_path(&ctx.request_root, id, num);
        if let Err(e) = std::fs::rename(&tmp_path, &data_path) {
            let _ = std::fs::remove_file(&tmp_path);
            send_status(
                &mut outcome.response,
                status::ERROR_INTERNAL,
                format!("spool commit: {e}"),
            );
            return;
        }
        if job.files.is_empty() {
            job.format.clone_from(&prep.format);
        }
        job.files.push(JobFile {
            num,
            filetype,
            size: written_bytes,
            name: doc_name,
            format: prep.format,
        });
        if prep.last {
            finalize_job_on_last_document(job, prep.printer_opt.as_ref());
        }
        if let Err(e) = job.save(&ctx.request_root) {
            ctx.report_persist_error(&format!("c{:05}", job.id), &e);
        }
        (num, job.clone())
    };

    ctx.event_with_state(
        events::Event::JobStateChanged,
        Some(&prep.dest),
        Some(id),
        Some(saved_job.state as i32),
        Some(saved_job.title.clone()),
        format!("Document {num} added to job {id}."),
    );
    outcome.response.code = status::OK;
    add_job_group(
        &mut outcome.response,
        &saved_job,
        ctx,
        &requested_attrs(req),
        &prep.policy,
    );
}

/// `Send-Document` (0x0006) accepting streaming [`DocumentInput`] (`BUG-22`,
/// `BUG-30`, `BUG-63`, `BUG-64`, `BUG-65`).
pub fn send_document(
    req: &IppMessage,
    outcome: &mut DispatchOutcome,
    ctx: &Ctx<'_>,
    uri_attr: Option<&Attribute>,
    doc: DocumentInput<'_>,
) {
    let Some(prep) = prevalidate_send_document(req, outcome, ctx, uri_attr, op::SEND_DOCUMENT)
    else {
        return;
    };
    attach_document_input_to_job(
        req,
        outcome,
        ctx,
        prep,
        doc,
        ctx.document_name.clone(),
        true,
    );
}

/// `Send-URI` (0x0007) — validates authz, ACL, `last-document`, `open_for_docs`,
/// format, compression, and document cap BEFORE remote URI fetch (`BUG-30`,
/// `BUG-65`), and forbids `file://`.
pub fn send_uri(
    req: &IppMessage,
    outcome: &mut DispatchOutcome,
    ctx: &Ctx<'_>,
    uri_attr: Option<&Attribute>,
) {
    let Some(prep) = prevalidate_send_document(req, outcome, ctx, uri_attr, op::SEND_URI) else {
        return;
    };
    if prep.files_len >= MAX_DOCUMENTS_PER_JOB {
        send_status(
            &mut outcome.response,
            status::ERROR_NOT_POSSIBLE,
            format!("Job already has the maximum of {MAX_DOCUMENTS_PER_JOB} documents."),
        );
        return;
    }
    let (raw, name) = match fetch_document_uri(req, ctx) {
        Ok(v) => v,
        Err((code, msg)) => {
            send_status(&mut outcome.response, code, msg);
            return;
        }
    };
    attach_document_input_to_job(
        req,
        outcome,
        ctx,
        prep,
        DocumentInput::Bytes(&raw),
        name,
        false,
    );
}

/// `Cancel-Job` (0x0008).
pub fn cancel_job(
    req: &IppMessage,
    outcome: &mut DispatchOutcome,
    ctx: &Ctx<'_>,
    uri_attr: Option<&Attribute>,
) {
    let Some(mut id) = job_id(req, uri_attr) else {
        send_status(
            &mut outcome.response,
            status::ERROR_NOT_FOUND,
            "Job not found.",
        );
        return;
    };
    if id == 0 {
        let Some(uri) = uri_attr.and_then(attr_text) else {
            send_status(
                &mut outcome.response,
                status::ERROR_NOT_FOUND,
                "Job not found.",
            );
            return;
        };
        let dest = {
            let registry = ctx.reg();
            let Some((p, _)) = registry.validate_dest(&uri) else {
                drop(registry);
                let policy = ctx.effective_policy_for_dest(None);
                if !authorize_op(ctx, outcome, &policy, op::CANCEL_JOB, None, Some(&uri)) {
                    return;
                }
                send_status(
                    &mut outcome.response,
                    status::ERROR_NOT_FOUND,
                    "The printer or class does not exist.",
                );
                return;
            };
            p.name.clone()
        };
        let jr = ctx.jobs_read();
        let active = jr.for_printer(&dest).find(|j| {
            matches!(
                j.state,
                JobState::Pending | JobState::PendingHeld | JobState::Processing
            )
        });
        let stopped = jr
            .for_printer(&dest)
            .find(|j| j.state == JobState::ProcessingStopped);
        if let Some(j) = active.or(stopped) {
            id = j.id;
        } else {
            drop(jr);
            let policy = ctx.effective_policy_for_dest(Some(&dest));
            if !authorize_op(ctx, outcome, &policy, op::CANCEL_JOB, None, Some(&dest)) {
                return;
            }
            send_status(
                &mut outcome.response,
                status::ERROR_NOT_POSSIBLE,
                format!("No active jobs on {dest}."),
            );
            return;
        }
    }

    let job_meta = ctx
        .jobs_read()
        .get(id)
        .map(|j| (j.username.clone(), j.dest.clone()));
    let Some((owner, dest)) = job_meta else {
        let policy = ctx.effective_policy_for_dest(None);
        if !authorize_op(ctx, outcome, &policy, op::CANCEL_JOB, None, None) {
            return;
        }
        send_status(
            &mut outcome.response,
            status::ERROR_NOT_FOUND,
            "Job not found.",
        );
        return;
    };
    let policy = ctx.effective_policy_for_dest(Some(&dest));
    if !authorize_op(
        ctx,
        outcome,
        &policy,
        op::CANCEL_JOB,
        Some(&owner),
        Some(&format!("job/{id}")),
    ) {
        return;
    }

    let mut jobs = ctx.jobs_write();
    let Some(j) = jobs.get_mut(id) else {
        send_status(
            &mut outcome.response,
            status::ERROR_NOT_FOUND,
            "Job not found.",
        );
        return;
    };
    if j.state.is_final() {
        send_status(
            &mut outcome.response,
            status::ERROR_NOT_POSSIBLE,
            "Job already completed.",
        );
        return;
    }
    j.state = JobState::Canceled;
    j.reasons = vec!["job-canceled-by-user".into()];
    j.completed_at = Some(now_secs());
    if let Err(e) = j.save(&ctx.request_root) {
        ctx.report_persist_error(&format!("c{:05}", j.id), &e);
    }
    let saved_job = j.clone();
    drop(jobs);

    // BUG-33: Emit `JobCompleted` BEFORE scheduling job-subscription expiry.
    ctx.event_with_state(
        events::Event::JobCompleted,
        Some(&dest),
        Some(id),
        Some(JobState::Canceled as i32),
        Some(saved_job.title.clone()),
        format!("Job {id} canceled."),
    );
    ctx.notify_cancel_job(id);
    ctx.audit(
        "Cancel-Job",
        Some(&format!("job/{id}")),
        "allowed",
        "canceled",
    );
    outcome.response.code = status::OK;
    add_job_group(
        &mut outcome.response,
        &saved_job,
        ctx,
        &requested_attrs(req),
        &policy,
    );
}

/// Shared body for `Cancel-Current-Job` (0x002d) and `Suspend-Current-Job` (0x002e).
fn transition_current_job(
    req: &IppMessage,
    outcome: &mut DispatchOutcome,
    ctx: &Ctx<'_>,
    uri_attr: Option<&Attribute>,
    op_code: u16,
    to_state: JobState,
) {
    let Some(uri) = uri_attr.and_then(attr_text) else {
        send_status(
            &mut outcome.response,
            status::ERROR_BAD_REQUEST,
            "Missing \"printer-uri\" attribute.",
        );
        return;
    };
    let dest = {
        let registry = ctx.reg();
        let Some((p, _)) = registry.validate_dest(&uri) else {
            drop(registry);
            let policy = ctx.effective_policy_for_dest(None);
            if !authorize_op(ctx, outcome, &policy, op_code, None, Some(&uri)) {
                return;
            }
            send_status(
                &mut outcome.response,
                status::ERROR_NOT_FOUND,
                "The printer does not exist.",
            );
            return;
        };
        p.name.clone()
    };
    let policy = ctx.effective_policy_for_dest(Some(&dest));
    let cur = ctx
        .jobs_read()
        .for_printer(&dest)
        .find(|j| j.state == JobState::Processing)
        .map(|j| (j.id, j.username.clone()));

    let Some((id, owner)) = cur else {
        if !authorize_op(ctx, outcome, &policy, op_code, None, Some(&dest)) {
            return;
        }
        send_status(
            &mut outcome.response,
            status::ERROR_NOT_FOUND,
            "No active job on printer.",
        );
        return;
    };
    if !authorize_op(
        ctx,
        outcome,
        &policy,
        op_code,
        Some(&owner),
        Some(&format!("job/{id}")),
    ) {
        return;
    }

    // BUG-67: `Suspend-Current-Job` MUST signal/stop the active pipeline via
    // `ctx.on_suspend_job`, or return `ERROR_OPERATION_NOT_SUPPORTED` cleanly
    // rather than lying with `OK` while the backend continues printing.
    if to_state == JobState::ProcessingStopped {
        let Some(ref suspend_hook) = ctx.on_suspend_job else {
            send_status(
                &mut outcome.response,
                status::ERROR_OPERATION_NOT_SUPPORTED,
                "Suspend-Current-Job is not supported.",
            );
            return;
        };
        let Ok(uid) = u32::try_from(id) else {
            send_status(
                &mut outcome.response,
                status::ERROR_NOT_POSSIBLE,
                "Invalid active job ID.",
            );
            return;
        };
        if !(suspend_hook)(uid) {
            send_status(
                &mut outcome.response,
                status::ERROR_OPERATION_NOT_SUPPORTED,
                "Suspend-Current-Job is not supported for this job.",
            );
            return;
        }
    }

    // BUG-67: Re-verify `j.state == JobState::Processing` inside `jobs_write()`
    // so a concurrently completed job is never overwritten.
    let Some(saved_job) = mutate_job_entry(ctx, id, outcome, |j, outcome| {
        if j.state != JobState::Processing {
            send_status(
                &mut outcome.response,
                status::ERROR_NOT_POSSIBLE,
                "Job is no longer processing.",
            );
            return false;
        }
        j.state = to_state;
        if to_state == JobState::Canceled {
            j.reasons = vec!["job-canceled-by-user".into()];
            j.completed_at = Some(now_secs());
        } else {
            j.reasons = vec!["job-suspended".into()];
        }
        true
    }) else {
        return;
    };

    let (ev, verb) = if to_state == JobState::Canceled {
        (events::Event::JobCompleted, "canceled")
    } else {
        (events::Event::JobStopped, "suspended")
    };
    // BUG-33: Emit `JobCompleted` BEFORE scheduling job-subscription expiry.
    ctx.event_with_state(
        ev,
        Some(&dest),
        Some(id),
        Some(to_state as i32),
        Some(saved_job.title.clone()),
        format!("Job {id} {verb}."),
    );
    if to_state == JobState::Canceled {
        ctx.notify_cancel_job(id);
    }
    ctx.audit(
        op::name(op_code),
        Some(&format!("job/{id}")),
        "allowed",
        verb,
    );
    outcome.response.code = status::OK;
    add_job_group(
        &mut outcome.response,
        &saved_job,
        ctx,
        &requested_attrs(req),
        &policy,
    );
}

/// `Cancel-Current-Job` (0x002d).
pub fn cancel_current_job(
    req: &IppMessage,
    outcome: &mut DispatchOutcome,
    ctx: &Ctx<'_>,
    uri_attr: Option<&Attribute>,
) {
    transition_current_job(
        req,
        outcome,
        ctx,
        uri_attr,
        op::CANCEL_CURRENT_JOB,
        JobState::Canceled,
    );
}

/// Verify caller identity for `Cancel-My-Jobs` and `Cancel-Jobs(my-jobs=true)`
/// (`PO-01`, `BUG-33`):
/// - Rejects anonymous callers (fail-closed) even when a custom `<Policy>`
///   omits `@OWNER` and falls through to `<Limit All>`.
/// - Rejects any `requesting-user-name` attribute that differs from verified
///   `ctx.username`.
fn verify_my_jobs_identity<'a>(
    ctx: &'a Ctx<'_>,
    outcome: &mut DispatchOutcome,
    op_name: &str,
    req_user: Option<&str>,
    target: Option<&str>,
) -> Option<&'a str> {
    let Some(user) = ctx.username.as_deref().filter(|s| !s.is_empty()) else {
        let effective_default =
            authz::resolve_auth_type(cups_config::AuthType::Default, ctx.default_auth_type);
        if matches!(
            effective_default,
            cups_config::AuthType::Negotiate | cups_config::AuthType::None
        ) {
            send_status(
                &mut outcome.response,
                status::ERROR_FORBIDDEN,
                format!("Authentication required for {op_name}."),
            );
            ctx.audit(
                op_name,
                target,
                "denied",
                format!("anonymous {op_name} rejected (auth disabled/unsupported)"),
            );
        } else {
            outcome.need_auth = true;
            outcome.auth_type = Some(cups_config::AuthType::Default);
            send_status(
                &mut outcome.response,
                status::ERROR_NOT_AUTHENTICATED,
                format!("Authentication required for {op_name}."),
            );
            ctx.audit(
                op_name,
                target,
                "auth-required",
                format!("anonymous {op_name} requires authentication"),
            );
        }
        return None;
    };
    if let Some(ru) = req_user {
        if !ru.eq_ignore_ascii_case(user) {
            send_status(
                &mut outcome.response,
                status::ERROR_FORBIDDEN,
                format!("Cannot cancel another user's jobs via {op_name}."),
            );
            ctx.audit(
                op_name,
                target,
                "denied",
                format!("requesting-user-name mismatch for authenticated user {user}"),
            );
            return None;
        }
    }
    Some(user)
}

/// `Cancel-My-Jobs` (0x0039) — cancels all non-final jobs owned by the
/// authenticated caller (`ctx.username`).
pub fn cancel_my_jobs(
    req: &IppMessage,
    outcome: &mut DispatchOutcome,
    ctx: &Ctx<'_>,
    uri_attr: Option<&Attribute>,
) {
    let auth_user = ctx.username.as_deref().filter(|s| !s.is_empty());
    let req_user = req
        .find(tags::OPERATION, "requesting-user-name")
        .and_then(attr_text);

    let uri_opt = uri_attr.and_then(attr_text);
    let dest = if let Some(ref uri) = uri_opt {
        if is_all_printers_uri(uri) {
            None
        } else {
            let registry = ctx.reg();
            let Some((p, _)) = registry.validate_dest(uri) else {
                drop(registry);
                let policy = ctx.effective_policy_for_dest(None);
                if !authorize_op(
                    ctx,
                    outcome,
                    &policy,
                    op::CANCEL_MY_JOBS,
                    auth_user,
                    Some(uri),
                ) {
                    return;
                }
                if verify_my_jobs_identity(
                    ctx,
                    outcome,
                    "Cancel-My-Jobs",
                    req_user.as_deref(),
                    Some(uri),
                )
                .is_none()
                {
                    return;
                }
                send_status(
                    &mut outcome.response,
                    status::ERROR_NOT_FOUND,
                    "The printer or class does not exist.",
                );
                return;
            };
            Some(p.name.clone())
        }
    } else {
        None
    };

    let policy = ctx.effective_policy_for_dest(dest.as_deref());
    if !authorize_op(
        ctx,
        outcome,
        &policy,
        op::CANCEL_MY_JOBS,
        auth_user,
        dest.as_deref(),
    ) {
        return;
    }

    let Some(user) = verify_my_jobs_identity(
        ctx,
        outcome,
        "Cancel-My-Jobs",
        req_user.as_deref(),
        dest.as_deref(),
    ) else {
        return;
    };

    // Resolve matching job IDs and check per-destination `op_policy` when
    // targeting all printers so restricted queues cannot be bypassed via `/`.
    let allowed_job_ids: std::collections::HashSet<i32> = {
        let jobs = ctx.jobs_read();
        let candidates: Vec<(i32, String)> = jobs
            .by_id
            .values()
            .filter(|j| {
                !j.state.is_final()
                    && dest.as_deref().is_none_or(|d| j.dest == d)
                    && j.username.eq_ignore_ascii_case(user)
            })
            .map(|j| (j.id, j.dest.clone()))
            .collect();
        drop(jobs);
        candidates
            .into_iter()
            .filter(|(_, jdest)| {
                dest.is_some() || {
                    let j_policy = ctx.effective_policy_for_dest(Some(jdest));
                    evaluate_op_decision(ctx, &j_policy, op::CANCEL_MY_JOBS, Some(user))
                        == authz::AccessDecision::Allowed
                }
            })
            .map(|(id, _)| id)
            .collect()
    };

    let now = now_secs();
    let mut canceled: Vec<(i32, String, String)> = Vec::new();
    {
        let mut jobs = ctx.jobs_write();
        for j in jobs.by_id.values_mut() {
            if j.state.is_final() || !allowed_job_ids.contains(&j.id) {
                continue;
            }
            if j.username.eq_ignore_ascii_case(user) {
                j.state = JobState::Canceled;
                j.reasons = vec!["job-canceled-by-user".into()];
                j.completed_at = Some(now);
                if let Err(e) = j.save(&ctx.request_root) {
                    ctx.report_persist_error(&format!("c{:05}", j.id), &e);
                }
                canceled.push((j.id, j.dest.clone(), j.title.clone()));
            }
        }
    }
    // BUG-33: Emit `JobCompleted` BEFORE scheduling job-subscription expiry.
    for (id, jdest, title) in &canceled {
        ctx.event_with_state(
            events::Event::JobCompleted,
            Some(jdest),
            Some(*id),
            Some(JobState::Canceled as i32),
            Some(title.clone()),
            format!("Job {id} canceled."),
        );
        ctx.notify_cancel_job(*id);
    }
    ctx.audit(
        "Cancel-My-Jobs",
        dest.as_deref(),
        "allowed",
        format!("user={user} canceled={}", canceled.len()),
    );
    outcome.response.code = status::OK;
}

/// `Cancel-Jobs` (0x0038) — enforces per-destination `op_policy` & queue ACL on
/// `/` and verified identity when `my-jobs=true` (`BUG-33`).
pub fn cancel_jobs(
    req: &IppMessage,
    outcome: &mut DispatchOutcome,
    ctx: &Ctx<'_>,
    uri_attr: Option<&Attribute>,
) {
    let Some(uri) = uri_attr.and_then(attr_text) else {
        send_status(
            &mut outcome.response,
            status::ERROR_BAD_REQUEST,
            "Missing \"printer-uri\" attribute.",
        );
        return;
    };
    let all = is_all_printers_uri(&uri);
    let dest_printer = if all {
        None
    } else {
        let registry = ctx.reg();
        let Some((p, _)) = registry.validate_dest(&uri) else {
            drop(registry);
            let policy = ctx.effective_policy_for_dest(None);
            if !authorize_op(ctx, outcome, &policy, op::CANCEL_JOBS, None, Some(&uri)) {
                return;
            }
            send_status(
                &mut outcome.response,
                status::ERROR_NOT_FOUND,
                "The printer or class does not exist.",
            );
            return;
        };
        Some(p.clone())
    };
    let dest = dest_printer.as_ref().map(|p| p.name.clone());
    let policy = ctx.effective_policy_name(dest_printer.as_ref()).to_string();
    if !authorize_op(
        ctx,
        outcome,
        &policy,
        op::CANCEL_JOBS,
        None,
        dest.as_deref(),
    ) {
        return;
    }
    if let Some(ref dp) = dest_printer {
        if !enforce_printer_user_allowed(ctx, outcome, dp, op::CANCEL_JOBS) {
            return;
        }
    }

    let my_jobs = req
        .find(tags::OPERATION, "my-jobs")
        .is_some_and(|a| matches!(a.first(), Some(Value::Boolean(true))));
    let my_user = if my_jobs {
        let req_user = req
            .find(tags::OPERATION, "requesting-user-name")
            .and_then(attr_text);
        let Some(u) = verify_my_jobs_identity(
            ctx,
            outcome,
            "Cancel-Jobs",
            req_user.as_deref(),
            dest.as_deref(),
        ) else {
            return;
        };
        Some(u.to_string())
    } else {
        None
    };

    // BUG-33: When targeting `/`, enforce each job's destination `op_policy`
    // and queue `AllowUser`/`DenyUser` ACL so restricted queues cannot be
    // bypassed via `Cancel-Jobs /`.
    let allowed_job_ids: std::collections::HashSet<i32> = {
        let candidates: Vec<(i32, String)> = {
            let jobs = ctx.jobs_read();
            jobs.by_id
                .values()
                .filter(|j| {
                    !j.state.is_final()
                        && dest.as_deref().is_none_or(|d| j.dest == d)
                        && my_user
                            .as_deref()
                            .is_none_or(|u| j.username.eq_ignore_ascii_case(u))
                })
                .map(|j| (j.id, j.dest.clone()))
                .collect()
        };
        candidates
            .into_iter()
            .filter(|(_, jdest)| {
                dest.is_some() || {
                    let dp = ctx.reg().find(jdest).cloned();
                    let j_policy = ctx.effective_policy_name(dp.as_ref()).to_string();
                    evaluate_op_decision(ctx, &j_policy, op::CANCEL_JOBS, my_user.as_deref())
                        == authz::AccessDecision::Allowed
                        && dp
                            .as_ref()
                            .is_none_or(|p| check_printer_user_allowed(ctx, p))
                }
            })
            .map(|(id, _)| id)
            .collect()
    };

    let now = now_secs();
    let mut canceled: Vec<(i32, String, String)> = Vec::new();
    {
        let mut jobs = ctx.jobs_write();
        for j in jobs.by_id.values_mut() {
            if j.state.is_final() || !allowed_job_ids.contains(&j.id) {
                continue;
            }
            if let Some(ref d) = dest {
                if &j.dest != d {
                    continue;
                }
            }
            if let Some(ref u) = my_user {
                if !j.username.eq_ignore_ascii_case(u) {
                    continue;
                }
            }
            j.state = JobState::Canceled;
            j.reasons = vec!["job-canceled-by-operator".into()];
            j.completed_at = Some(now);
            if let Err(e) = j.save(&ctx.request_root) {
                ctx.report_persist_error(&format!("c{:05}", j.id), &e);
            }
            canceled.push((j.id, j.dest.clone(), j.title.clone()));
        }
    }
    // BUG-33: Emit `JobCompleted` BEFORE scheduling job-subscription expiry.
    for (id, jdest, title) in &canceled {
        ctx.event_with_state(
            events::Event::JobCompleted,
            Some(jdest),
            Some(*id),
            Some(JobState::Canceled as i32),
            Some(title.clone()),
            format!("Job {id} canceled."),
        );
        ctx.notify_cancel_job(*id);
    }
    ctx.audit(
        "Cancel-Jobs",
        dest.as_deref(),
        "allowed",
        format!("canceled={}", canceled.len()),
    );
    outcome.response.code = status::OK;
}

/// `Purge-Jobs` (0x0012) — enforces per-destination `op_policy` on `/` and
/// emits `JobCompleted` before scheduling subscription expiry (`BUG-33`).
pub fn purge_jobs(
    req: &IppMessage,
    outcome: &mut DispatchOutcome,
    ctx: &Ctx<'_>,
    uri_attr: Option<&Attribute>,
) {
    let dest_printer = if let Some(uri) = uri_attr.and_then(attr_text) {
        if is_all_printers_uri(&uri) {
            None
        } else {
            let registry = ctx.reg();
            let Some((p, _)) = registry.validate_dest(&uri) else {
                drop(registry);
                let policy = ctx.effective_policy_for_dest(None);
                if !authorize_op(ctx, outcome, &policy, op::PURGE_JOBS, None, Some(&uri)) {
                    return;
                }
                send_status(
                    &mut outcome.response,
                    status::ERROR_NOT_FOUND,
                    "The printer or class does not exist.",
                );
                return;
            };
            Some(p.clone())
        }
    } else {
        None
    };

    let dest = dest_printer.as_ref().map(|p| p.name.clone());
    let policy = ctx.effective_policy_name(dest_printer.as_ref()).to_string();
    // Purge-Jobs requires @SYSTEM (owner = None).
    if !authorize_op(ctx, outcome, &policy, op::PURGE_JOBS, None, dest.as_deref()) {
        return;
    }
    if let Some(ref dp) = dest_printer {
        if !enforce_printer_user_allowed(ctx, outcome, dp, op::PURGE_JOBS) {
            return;
        }
    }

    let allowed_job_ids: std::collections::HashSet<i32> = {
        let candidates: Vec<(i32, String)> = {
            let jobs = ctx.jobs_read();
            jobs.by_id
                .values()
                .filter(|j| dest.as_deref().is_none_or(|d| j.dest == d))
                .map(|j| (j.id, j.dest.clone()))
                .collect()
        };
        candidates
            .into_iter()
            .filter(|(_, jdest)| {
                dest.is_some() || {
                    let dp = ctx.reg().find(jdest).cloned();
                    let j_policy = ctx.effective_policy_name(dp.as_ref()).to_string();
                    evaluate_op_decision(ctx, &j_policy, op::PURGE_JOBS, None)
                        == authz::AccessDecision::Allowed
                        && dp
                            .as_ref()
                            .is_none_or(|p| check_printer_user_allowed(ctx, p))
                }
            })
            .map(|(id, _)| id)
            .collect()
    };

    let purge_history = req
        .find(tags::OPERATION, "purge-jobs")
        .is_none_or(|a| matches!(a.first(), Some(Value::Boolean(true))));
    let now = now_secs();
    let mut ids_to_cancel = Vec::new();
    let mut ids_to_remove = Vec::new();
    {
        let mut jobs = ctx.jobs_write();
        for j in jobs.by_id.values_mut() {
            if !allowed_job_ids.contains(&j.id) {
                continue;
            }
            if let Some(ref d) = dest {
                if &j.dest != d {
                    continue;
                }
            }
            if !j.state.is_final() {
                j.state = JobState::Canceled;
                j.reasons = vec!["job-canceled-by-operator".into()];
                j.completed_at = Some(now);
                if let Err(e) = j.save(&ctx.request_root) {
                    ctx.report_persist_error(&format!("c{:05}", j.id), &e);
                }
                ids_to_cancel.push((j.id, j.dest.clone(), j.title.clone()));
            }
            if purge_history {
                ids_to_remove.push(j.id);
            }
        }
        for id in &ids_to_remove {
            let _ = jobs.remove(&ctx.request_root, *id);
        }
    }
    // BUG-33: Emit `JobCompleted` BEFORE scheduling job-subscription expiry.
    for (id, jdest, title) in &ids_to_cancel {
        ctx.event_with_state(
            events::Event::JobCompleted,
            Some(jdest),
            Some(*id),
            Some(JobState::Canceled as i32),
            Some(title.clone()),
            format!("Job {id} purged."),
        );
        ctx.notify_cancel_job(*id);
    }
    ctx.audit(
        "Purge-Jobs",
        dest.as_deref(),
        "allowed",
        format!(
            "canceled={} purged={}",
            ids_to_cancel.len(),
            ids_to_remove.len()
        ),
    );
    outcome.response.code = status::OK;
}

/// `Suspend-Current-Job` (0x002e).
pub fn suspend_current_job(
    req: &IppMessage,
    outcome: &mut DispatchOutcome,
    ctx: &Ctx<'_>,
    uri_attr: Option<&Attribute>,
) {
    transition_current_job(
        req,
        outcome,
        ctx,
        uri_attr,
        op::SUSPEND_CURRENT_JOB,
        JobState::ProcessingStopped,
    );
}

/// Shared authorized single-job lookup returning `(job_clone, policy_name)`.
fn read_authorized_job(
    req: &IppMessage,
    outcome: &mut DispatchOutcome,
    ctx: &Ctx<'_>,
    uri_attr: Option<&Attribute>,
    op_code: u16,
) -> Option<(Job, String)> {
    let Some(id) = job_id(req, uri_attr) else {
        send_status(
            &mut outcome.response,
            status::ERROR_NOT_FOUND,
            "Job not found.",
        );
        return None;
    };
    let job = ctx.jobs_read().get(id).cloned();
    let Some(job) = job else {
        let policy = ctx.effective_policy_for_dest(None);
        if !authorize_op(ctx, outcome, &policy, op_code, None, None) {
            return None;
        }
        send_status(
            &mut outcome.response,
            status::ERROR_NOT_FOUND,
            "Job not found.",
        );
        return None;
    };
    let dest_printer = ctx.reg().find(&job.dest).cloned();
    let policy = ctx.effective_policy_name(dest_printer.as_ref()).to_string();
    if !authorize_op(
        ctx,
        outcome,
        &policy,
        op_code,
        Some(&job.username),
        Some(&format!("job/{id}")),
    ) {
        return None;
    }
    if let Some(ref printer) = dest_printer {
        if !enforce_printer_user_allowed(ctx, outcome, printer, op_code) {
            return None;
        }
    }
    Some((job, policy))
}

/// Mutate job `id` under the write lock, persist to disk, and return a snapshot.
/// Returns `None` if the job disappeared concurrently or `f` set an error.
fn mutate_job_entry<F>(ctx: &Ctx<'_>, id: i32, outcome: &mut DispatchOutcome, f: F) -> Option<Job>
where
    F: FnOnce(&mut Job, &mut DispatchOutcome) -> bool,
{
    let mut jobs = ctx.jobs_write();
    let Some(j) = jobs.get_mut(id) else {
        send_status(
            &mut outcome.response,
            status::ERROR_NOT_FOUND,
            "Job not found.",
        );
        return None;
    };
    if !f(j, outcome) {
        return None;
    }
    if let Err(e) = j.save(&ctx.request_root) {
        ctx.report_persist_error(&format!("c{:05}", j.id), &e);
    }
    Some(j.clone())
}

/// Shared authorized single-job lookup helper.
fn lookup_and_authorize_job(
    req: &IppMessage,
    outcome: &mut DispatchOutcome,
    ctx: &Ctx<'_>,
    uri_attr: Option<&Attribute>,
    op_code: u16,
) -> Option<(i32, String, String)> {
    let (job, policy) = read_authorized_job(req, outcome, ctx, uri_attr, op_code)?;
    Some((job.id, job.dest, policy))
}

/// `Hold-Job` (0x000c) — rejects `"no-hold"` and `Processing` jobs, and
/// preserves system/auth/incomplete hold reasons (`BUG-31`).
pub fn hold_job(
    req: &IppMessage,
    outcome: &mut DispatchOutcome,
    ctx: &Ctx<'_>,
    uri_attr: Option<&Attribute>,
) {
    let Some((id, dest, policy)) =
        lookup_and_authorize_job(req, outcome, ctx, uri_attr, op::HOLD_JOB)
    else {
        return;
    };
    let hold_until = req
        .find(tags::OPERATION, "job-hold-until")
        .and_then(attr_text)
        .unwrap_or_else(|| "indefinite".into());
    if hold_until == "no-hold" || !SUPPORTED_HOLD_UNTIL.contains(&hold_until.as_str()) {
        send_status(
            &mut outcome.response,
            status::ERROR_ATTRIBUTES_OR_VALUES,
            format!("Unsupported job-hold-until \"{hold_until}\"."),
        );
        return;
    }
    let Some(saved_job) = mutate_job_entry(ctx, id, outcome, |j, outcome| {
        if j.state.is_final() || j.state == JobState::Processing {
            send_status(
                &mut outcome.response,
                status::ERROR_NOT_POSSIBLE,
                "Cannot hold a completed or processing job.",
            );
            return false;
        }
        j.state = JobState::PendingHeld;
        j.hold_until = Some(hold_until);
        j.reasons.retain(|r| r != "none");
        if !j.reasons.iter().any(|r| r == "job-hold-until-specified") {
            j.reasons.push("job-hold-until-specified".into());
        }
        true
    }) else {
        return;
    };

    ctx.event_with_state(
        events::Event::JobStateChanged,
        Some(&dest),
        Some(id),
        Some(JobState::PendingHeld as i32),
        Some(saved_job.title.clone()),
        format!("Job {id} held."),
    );
    ctx.audit("Hold-Job", Some(&format!("job/{id}")), "allowed", "held");
    outcome.response.code = status::OK;
    add_job_group(
        &mut outcome.response,
        &saved_job,
        ctx,
        &requested_attrs(req),
        &policy,
    );
}

/// `Release-Job` (0x000d) / `Resume-Job` (0x002f) / `Close-Job` (0x003b) —
/// refuses bypassing `cups-held-for-authentication`, `job-data-insufficient`,
/// and non-admin bypass of `hold-new-jobs` (`BUG-31`).
pub fn release_or_resume_job(
    req: &IppMessage,
    outcome: &mut DispatchOutcome,
    ctx: &Ctx<'_>,
    uri_attr: Option<&Attribute>,
) {
    let Some((id, dest, policy)) = lookup_and_authorize_job(req, outcome, ctx, uri_attr, req.code)
    else {
        return;
    };
    let dest_holds_new = ctx.reg().find(&dest).is_some_and(printer_holds_new_jobs);
    let is_close = req.code == op::CLOSE_JOB;
    let Some(saved_job) = mutate_job_entry(ctx, id, outcome, |j, outcome| {
        if j.state.is_final() {
            send_status(
                &mut outcome.response,
                status::ERROR_NOT_POSSIBLE,
                "Job is already completed.",
            );
            return false;
        }
        if j.state == JobState::Processing {
            send_status(
                &mut outcome.response,
                status::ERROR_NOT_POSSIBLE,
                "Job is already processing.",
            );
            return false;
        }
        if j.files.is_empty() {
            send_status(
                &mut outcome.response,
                status::ERROR_NOT_POSSIBLE,
                "Job has no documents.",
            );
            return false;
        }
        if is_close {
            j.reasons.retain(|r| r != "job-data-insufficient");
            let auth_held = j
                .reasons
                .iter()
                .any(|r| r == "cups-held-for-authentication");
            if auth_held {
                j.state = JobState::PendingHeld;
                if j.hold_until.is_some()
                    && !j.reasons.iter().any(|r| r == "job-hold-until-specified")
                {
                    j.reasons.push("job-hold-until-specified".into());
                } else if dest_holds_new {
                    j.hold_until = Some("indefinite".into());
                    if !j.reasons.iter().any(|r| r == "hold-new-jobs") {
                        j.reasons.push("hold-new-jobs".into());
                    }
                }
            } else if j.hold_until.is_some() {
                j.state = JobState::PendingHeld;
                j.reasons.retain(|r| r != "none");
                if !j.reasons.iter().any(|r| r == "job-hold-until-specified") {
                    j.reasons.push("job-hold-until-specified".into());
                }
            } else if dest_holds_new {
                j.state = JobState::PendingHeld;
                j.hold_until = Some("indefinite".into());
                j.reasons = vec!["hold-new-jobs".into()];
            } else {
                j.state = JobState::Pending;
                j.reasons = vec!["none".into()];
            }
        } else {
            if j.reasons
                .iter()
                .any(|r| r == "cups-held-for-authentication")
            {
                send_status(
                    &mut outcome.response,
                    status::ERROR_NOT_POSSIBLE,
                    "Job is held for authentication; use CUPS-Authenticate-Job.",
                );
                return false;
            }
            if j.reasons.iter().any(|r| r == "job-data-insufficient") {
                send_status(
                    &mut outcome.response,
                    status::ERROR_NOT_POSSIBLE,
                    "Job is awaiting document data; use Send-Document or Close-Job.",
                );
                return false;
            }
            if j.reasons.iter().any(|r| r == "hold-new-jobs") && !ctx.is_system_admin() {
                send_status(
                    &mut outcome.response,
                    status::ERROR_FORBIDDEN,
                    "Only administrators may release jobs held by Hold-New-Jobs.",
                );
                return false;
            }
            j.state = JobState::Pending;
            j.hold_until = None;
            j.completed_at = None;
            j.reasons = vec!["none".into()];
        }
        true
    }) else {
        return;
    };

    ctx.event_with_state(
        events::Event::JobStateChanged,
        Some(&dest),
        Some(id),
        Some(saved_job.state as i32),
        Some(saved_job.title.clone()),
        format!("Job {id} state updated."),
    );
    ctx.audit(
        op::name(req.code),
        Some(&format!("job/{id}")),
        "allowed",
        "pending",
    );
    outcome.response.code = status::OK;
    add_job_group(
        &mut outcome.response,
        &saved_job,
        ctx,
        &requested_attrs(req),
        &policy,
    );
}

/// `Restart-Job` (0x000e) — restarts a completed/canceled/held job if spool
/// files are still preserved; rejects `Processing` and auth-held jobs and
/// validates `job-hold-until` (`BUG-31`).
pub fn restart_job(
    req: &IppMessage,
    outcome: &mut DispatchOutcome,
    ctx: &Ctx<'_>,
    uri_attr: Option<&Attribute>,
) {
    let Some((id, dest, policy)) =
        lookup_and_authorize_job(req, outcome, ctx, uri_attr, op::RESTART_JOB)
    else {
        return;
    };
    let raw_hold = req
        .find(tags::OPERATION, "job-hold-until")
        .or_else(|| req.find(tags::JOB, "job-hold-until"))
        .and_then(attr_text);
    if let Some(ref h) = raw_hold {
        if !SUPPORTED_HOLD_UNTIL.contains(&h.as_str()) {
            send_status(
                &mut outcome.response,
                status::ERROR_ATTRIBUTES_OR_VALUES,
                format!("Unsupported job-hold-until \"{h}\"."),
            );
            return;
        }
    }
    let hold_until = raw_hold.filter(|h| h != "no-hold");
    let Some(saved_job) = mutate_job_entry(ctx, id, outcome, |j, outcome| {
        if j.state == JobState::Processing {
            send_status(
                &mut outcome.response,
                status::ERROR_NOT_POSSIBLE,
                "Cannot restart a processing job.",
            );
            return false;
        }
        if j.reasons
            .iter()
            .any(|r| r == "cups-held-for-authentication")
        {
            send_status(
                &mut outcome.response,
                status::ERROR_NOT_POSSIBLE,
                "Job is held for authentication; use CUPS-Authenticate-Job.",
            );
            return false;
        }
        if j.files.is_empty()
            || !j
                .files
                .iter()
                .all(|f| Job::data_path(&ctx.request_root, id, f.num).is_file())
        {
            send_status(
                &mut outcome.response,
                status::ERROR_NOT_POSSIBLE,
                "Job document files are no longer available for restart.",
            );
            return false;
        }
        j.completed_at = None;
        j.processing_at = None;
        if let Some(h) = hold_until {
            j.state = JobState::PendingHeld;
            j.hold_until = Some(h);
            j.reasons = vec!["job-hold-until-specified".into()];
        } else {
            j.state = JobState::Pending;
            j.hold_until = None;
            j.reasons = vec!["job-restarted".into()];
        }
        true
    }) else {
        return;
    };

    ctx.event_with_state(
        events::Event::JobStateChanged,
        Some(&dest),
        Some(id),
        Some(saved_job.state as i32),
        Some(saved_job.title.clone()),
        format!("Job {id} restarted."),
    );
    ctx.audit(
        "Restart-Job",
        Some(&format!("job/{id}")),
        "allowed",
        "restarted",
    );
    outcome.response.code = status::OK;
    add_job_group(
        &mut outcome.response,
        &saved_job,
        ctx,
        &requested_attrs(req),
        &policy,
    );
}

/// `Resubmit-Job` (0x003a) and `Reprocess-Job` (0x002c) — streams preserved
/// spool files one-by-one outside `jobs_write()`, unlinks partial copies on
/// error, and re-checks quotas atomically on commit (`BUG-30`, `BUG-63`,
/// `BUG-64`, `BUG-68`).
pub fn resubmit_or_reprocess_job(
    req: &IppMessage,
    outcome: &mut DispatchOutcome,
    ctx: &Ctx<'_>,
    uri_attr: Option<&Attribute>,
) {
    let Some((mut src, policy)) = read_authorized_job(req, outcome, ctx, uri_attr, req.code) else {
        return;
    };
    // Ensure full client IPP attributes are hydrated for cache-loaded jobs (`BUG-35`).
    let _ = src.ensure_attrs_loaded(&ctx.request_root);
    let src_id = src.id;
    let dest = src.dest.clone();
    let Some(p) = ctx.reg().find(&dest).cloned() else {
        send_status(
            &mut outcome.response,
            status::ERROR_NOT_FOUND,
            "The printer or class does not exist.",
        );
        return;
    };
    if !p.accepting {
        send_status(
            &mut outcome.response,
            status::ERROR_NOT_ACCEPTING_JOBS,
            "Destination is not accepting jobs.",
        );
        return;
    }
    if !enforce_printer_user_allowed(ctx, outcome, &p, req.code) {
        return;
    }
    if src.files.is_empty() {
        send_status(
            &mut outcome.response,
            status::ERROR_NOT_POSSIBLE,
            "Source job has no preserved documents.",
        );
        return;
    }

    let user = originating_user(req, ctx);
    let ignored = if req.code == op::RESUBMIT_JOB {
        match validate_job_attrs(req, ctx) {
            Ok(u) => u,
            Err((code, msg, unsup)) => {
                for a in unsup {
                    outcome.response.push(tags::UNSUPPORTED_GROUP, a);
                }
                send_status(&mut outcome.response, code, msg);
                return;
            }
        }
    } else {
        Vec::new()
    };
    let planned_subs = match validate_embedded_job_subscriptions(req) {
        Ok(s) => s,
        Err((code, msg)) => {
            send_status(&mut outcome.response, code, msg);
            return;
        }
    };

    let override_attrs: Vec<Attribute> = if req.code == op::RESUBMIT_JOB {
        collect_supported_job_attrs(req)
    } else {
        Vec::new()
    };
    let copies = override_attrs
        .iter()
        .find(|a| a.name == "copies")
        .and_then(attr_int)
        .map_or(src.copies, |v| v as i32);

    // Pre-verify every preserved source file via `O_NOFOLLOW | O_NONBLOCK`
    // without loading any document payload into heap RAM (`BUG-30`).
    let max_file_bytes = ctx.max_decompressed_size as u64;
    let mut total_bytes: u64 = 0;
    for f in &src.files {
        let path = Job::data_path(&ctx.request_root, src_id, f.num);
        let Ok((_file, file_len)) = open_regular_nofollow(&path) else {
            send_status(
                &mut outcome.response,
                status::ERROR_NOT_POSSIBLE,
                "Source job document files are no longer available.",
            );
            return;
        };
        if file_len > max_file_bytes {
            send_status(
                &mut outcome.response,
                status::ERROR_NOT_POSSIBLE,
                "Source job document exceeds maximum allowed size.",
            );
            return;
        }
        total_bytes = total_bytes.saturating_add(file_len);
    }

    // Reserve a fresh job ID under a brief lock after checking quotas.
    let new_id = {
        let mut jobs = ctx.jobs_write();
        if let Err((code, msg)) =
            check_job_limits_and_quotas_locked(ctx, &jobs, &p, &user, total_bytes, copies)
        {
            send_status(&mut outcome.response, code, msg);
            return;
        }
        match jobs.try_alloc_id() {
            Ok(id) => id,
            Err(e) => {
                send_status(
                    &mut outcome.response,
                    status::ERROR_INTERNAL,
                    format!("cannot allocate job ID: {e}"),
                );
                return;
            }
        }
    };

    // Stream source spool files one-by-one OUTSIDE `ctx.jobs_write()` and clean
    // up every created file if any step fails (`BUG-30`, `BUG-64`).
    let mut created_paths: Vec<PathBuf> = Vec::with_capacity(src.files.len());
    let mut copied_files: Vec<JobFile> = Vec::with_capacity(src.files.len());
    let mut copied_bytes: u64 = 0;
    for (idx, f) in src.files.iter().enumerate() {
        let num = idx as u32 + 1;
        let src_path = Job::data_path(&ctx.request_root, src_id, f.num);
        let dst_path = Job::data_path(&ctx.request_root, new_id, num);
        let Ok((mut src_file, _)) = open_regular_nofollow(&src_path) else {
            for pth in &created_paths {
                let _ = std::fs::remove_file(pth);
            }
            send_status(
                &mut outcome.response,
                status::ERROR_NOT_POSSIBLE,
                "Source job document files are no longer available.",
            );
            return;
        };
        let written = match stream_to_spool_path(
            &ctx.request_root,
            &dst_path,
            "resub",
            &mut src_file,
            Some(max_file_bytes),
        ) {
            Ok(n) => n,
            Err(e) => {
                for pth in &created_paths {
                    let _ = std::fs::remove_file(pth);
                }
                send_status(
                    &mut outcome.response,
                    status::ERROR_INTERNAL,
                    format!("spool copy failed: {e}"),
                );
                return;
            }
        };
        created_paths.push(dst_path);
        copied_bytes = copied_bytes.saturating_add(written);
        copied_files.push(JobFile {
            num,
            filetype: f.filetype.clone(),
            size: written,
            name: f.name.clone(),
            format: f.format.clone(),
        });
    }

    let saved_job = {
        let mut jobs = ctx.jobs_write();
        if let Err((code, msg)) =
            check_job_limits_and_quotas_locked(ctx, &jobs, &p, &user, copied_bytes, copies)
        {
            for pth in &created_paths {
                let _ = std::fs::remove_file(pth);
            }
            send_status(&mut outcome.response, code, msg);
            return;
        }
        let mut new_job = match Job::try_new(new_id, dest.clone(), user.clone()) {
            Ok(j) => j,
            Err(e) => {
                for pth in &created_paths {
                    let _ = std::fs::remove_file(pth);
                }
                send_status(
                    &mut outcome.response,
                    status::ERROR_INTERNAL,
                    format!("cannot initialize job: {e}"),
                );
                return;
            }
        };
        new_job.originating_host = ctx.client_addr.to_string();
        new_job.title = req
            .find(tags::OPERATION, "job-name")
            .and_then(attr_text)
            .unwrap_or_else(|| src.title.clone());
        new_job.copies = copies;
        new_job.priority = override_attrs
            .iter()
            .find(|a| a.name == "job-priority")
            .and_then(attr_int)
            .map_or(src.priority, |v| v.clamp(1, 100) as i32);
        new_job.format.clone_from(&src.format);
        new_job.attrs = src
            .attrs
            .iter()
            .filter(|a| is_supported_persisted_job_attr(a.name.as_str().as_ref()))
            .cloned()
            .collect();
        new_job.options = src
            .options
            .iter()
            .filter(|(k, _)| JOB_OPTION_ALLOWLIST.contains(&k.as_str()))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        for a in &override_attrs {
            new_job.attrs.retain(|e| e.name != a.name);
            new_job.attrs.push(a.clone());
        }
        for (k, v) in extract_job_options(&override_attrs) {
            new_job.options.insert(k, v);
        }

        if let Some(hold) = hold_requested(&new_job.attrs) {
            new_job.state = JobState::PendingHeld;
            new_job.hold_until = Some(hold);
            new_job.reasons = vec!["job-hold-until-specified".into()];
        } else if printer_holds_new_jobs(&p) {
            new_job.state = JobState::PendingHeld;
            new_job.hold_until = Some("indefinite".into());
            new_job.reasons = vec!["hold-new-jobs".into()];
        }
        new_job.files = copied_files;

        let saved = new_job.clone();
        if let Err(e) = jobs.add(&ctx.request_root, new_job) {
            for pth in &created_paths {
                let _ = std::fs::remove_file(pth);
            }
            send_status(
                &mut outcome.response,
                status::ERROR_INTERNAL,
                format!("cannot save job: {e}"),
            );
            return;
        }
        saved
    };

    ctx.event_with_state(
        events::Event::JobCreated,
        Some(&dest),
        Some(new_id),
        Some(saved_job.state as i32),
        Some(saved_job.title.clone()),
        format!("Job {new_id} created from job {src_id}."),
    );
    ctx.audit(
        op::name(req.code),
        Some(&format!("job/{new_id}")),
        "allowed",
        format!("source=job/{src_id} dest={dest}"),
    );
    if ignored.is_empty() {
        outcome.response.code = status::OK;
    } else {
        for a in ignored {
            outcome.response.push(tags::UNSUPPORTED_GROUP, a);
        }
        outcome.response.code = status::OK_IGNORED_OR_SUBSTITUTED;
    }
    add_job_group(
        &mut outcome.response,
        &saved_job,
        ctx,
        &requested_attrs(req),
        &policy,
    );
    commit_embedded_job_subscriptions(planned_subs, &mut outcome.response, ctx, new_id, &dest);
}

/// `Promote-Job` (0x0030) — raise a non-final job to top priority (100).
pub fn promote_job(
    req: &IppMessage,
    outcome: &mut DispatchOutcome,
    ctx: &Ctx<'_>,
    uri_attr: Option<&Attribute>,
) {
    let Some((id, dest, policy)) =
        lookup_and_authorize_job(req, outcome, ctx, uri_attr, op::PROMOTE_JOB)
    else {
        return;
    };
    let Some(saved_job) = mutate_job_entry(ctx, id, outcome, |j, outcome| {
        if j.state.is_final() {
            send_status(
                &mut outcome.response,
                status::ERROR_NOT_POSSIBLE,
                "Cannot promote a completed job.",
            );
            return false;
        }
        j.priority = 100;
        true
    }) else {
        return;
    };

    ctx.event_with_state(
        events::Event::JobConfigChanged,
        Some(&dest),
        Some(id),
        Some(saved_job.state as i32),
        Some(saved_job.title.clone()),
        format!("Job {id} promoted."),
    );
    ctx.audit(
        "Promote-Job",
        Some(&format!("job/{id}")),
        "allowed",
        "priority=100",
    );
    outcome.response.code = status::OK;
    add_job_group(
        &mut outcome.response,
        &saved_job,
        ctx,
        &requested_attrs(req),
        &policy,
    );
}

/// `Schedule-Job-After` (0x0031) — schedule `job` immediately after `job-id-next`
/// (or at the back of the queue if omitted), adjusting priority cleanly.
pub fn schedule_job_after(
    req: &IppMessage,
    outcome: &mut DispatchOutcome,
    ctx: &Ctx<'_>,
    uri_attr: Option<&Attribute>,
) {
    let Some((id, dest, policy)) =
        lookup_and_authorize_job(req, outcome, ctx, uri_attr, op::SCHEDULE_JOB_AFTER)
    else {
        return;
    };
    let after_id = req
        .find(tags::OPERATION, "job-id-next")
        .and_then(attr_int)
        .map(|v| v as i32)
        .or_else(|| {
            req.find(tags::OPERATION, "job-uri-next")
                .and_then(attr_text)
                .filter(|u| u.contains("/jobs/"))
                .and_then(|u| u.rsplit('/').next().and_then(|s| s.parse::<i32>().ok()))
        });

    // BUG-109: Reject scheduling a job after itself.
    if after_id == Some(id) {
        send_status(
            &mut outcome.response,
            status::ERROR_NOT_POSSIBLE,
            "A job cannot be scheduled after itself.",
        );
        return;
    }

    let mut jobs = ctx.jobs_write();
    let new_priority = if let Some(aid) = after_id {
        let Some(ref_job) = jobs.get(aid) else {
            send_status(
                &mut outcome.response,
                status::ERROR_NOT_FOUND,
                format!("Reference job {aid} not found."),
            );
            return;
        };
        if ref_job.dest != dest {
            send_status(
                &mut outcome.response,
                status::ERROR_NOT_POSSIBLE,
                "Reference job belongs to a different printer.",
            );
            return;
        }
        (ref_job.priority - 1).clamp(1, 100)
    } else {
        1
    };

    let Some(j) = jobs.get_mut(id) else {
        send_status(
            &mut outcome.response,
            status::ERROR_NOT_FOUND,
            "Job not found.",
        );
        return;
    };
    if j.state.is_final() {
        send_status(
            &mut outcome.response,
            status::ERROR_NOT_POSSIBLE,
            "Cannot reschedule a completed job.",
        );
        return;
    }
    j.priority = new_priority;
    if let Some(aid) = after_id {
        j.options
            .insert("job-scheduled-after".into(), aid.to_string());
    }
    if let Err(e) = j.save(&ctx.request_root) {
        ctx.report_persist_error(&format!("c{:05}", j.id), &e);
    }
    let saved_job = j.clone();
    drop(jobs);

    ctx.event_with_state(
        events::Event::JobConfigChanged,
        Some(&dest),
        Some(id),
        Some(saved_job.state as i32),
        Some(saved_job.title.clone()),
        format!("Job {id} rescheduled (priority={new_priority})."),
    );
    ctx.audit(
        "Schedule-Job-After",
        Some(&format!("job/{id}")),
        "allowed",
        format!("priority={new_priority} after={after_id:?}"),
    );
    outcome.response.code = status::OK;
    add_job_group(
        &mut outcome.response,
        &saved_job,
        ctx,
        &requested_attrs(req),
        &policy,
    );
}

/// `Set-Job-Attributes` (0x0014) — update settable attributes on an active job.
pub fn set_job_attributes(
    req: &IppMessage,
    outcome: &mut DispatchOutcome,
    ctx: &Ctx<'_>,
    uri_attr: Option<&Attribute>,
) {
    let Some((id, dest, policy)) =
        lookup_and_authorize_job(req, outcome, ctx, uri_attr, op::SET_JOB_ATTRIBUTES)
    else {
        return;
    };

    let job_group_attrs: Vec<Attribute> = req
        .groups
        .iter()
        .find(|g| g.tag == tags::JOB)
        .map(|g| g.attributes.clone())
        .unwrap_or_default();

    // Reject non-settable attributes cleanly.
    let mut not_settable = Vec::new();
    for a in &job_group_attrs {
        let name = a.name.as_str();
        if !SETTABLE_JOB_ATTRS.contains(&name.as_ref()) {
            not_settable.push(Attribute::new(
                name.as_ref(),
                tags::NOTSETTABLE,
                vec![Value::NotSettable],
            ));
        }
    }
    if !not_settable.is_empty() {
        for a in not_settable {
            outcome.response.push(tags::UNSUPPORTED_GROUP, a);
        }
        send_status(
            &mut outcome.response,
            status::ERROR_ATTRIBUTES_NOT_SETTABLE,
            "One or more attributes are not settable.",
        );
        return;
    }

    if let Err((code, msg, unsup)) = validate_job_attrs(req, ctx) {
        for a in unsup {
            outcome.response.push(tags::UNSUPPORTED_GROUP, a);
        }
        send_status(&mut outcome.response, code, msg);
        return;
    }

    // Snapshot destination printer BEFORE acquiring `jobs_write()` to preserve
    // global `reg -> jobs` lock order (`BUG-31`, `BUG-63`).
    let dest_printer = ctx.reg().find(&dest).cloned();

    let saved_job = {
        let mut jobs = ctx.jobs_write();
        let Some(existing) = jobs.get(id) else {
            send_status(
                &mut outcome.response,
                status::ERROR_NOT_FOUND,
                "Job not found.",
            );
            return;
        };
        if existing.state.is_final() {
            send_status(
                &mut outcome.response,
                status::ERROR_NOT_POSSIBLE,
                "Cannot modify attributes of a completed job.",
            );
            return;
        }

        // BUG-31 + BUG-63: Enforce `job-page-limit` atomically if `copies`
        // increases, and block releasing protected hold reasons via `no-hold`.
        if let Some(new_c) = job_group_attrs
            .iter()
            .find(|a| a.name == "copies")
            .and_then(attr_int)
            .map(|c| c as i32)
        {
            if new_c > existing.copies {
                if let Some(ref p) = dest_printer {
                    let delta = u64::try_from(new_c - existing.copies).unwrap_or(u64::MAX);
                    if let Err((code, msg)) =
                        check_job_page_limit_increase_locked(&jobs, p, &existing.username, delta)
                    {
                        send_status(&mut outcome.response, code, msg);
                        return;
                    }
                }
            }
        }
        if let Some(hold_val) = job_group_attrs
            .iter()
            .find(|a| a.name == "job-hold-until")
            .and_then(attr_text)
        {
            if hold_val == "no-hold" {
                if existing
                    .reasons
                    .iter()
                    .any(|r| r == "cups-held-for-authentication")
                {
                    send_status(
                        &mut outcome.response,
                        status::ERROR_NOT_POSSIBLE,
                        "Job is held for authentication; use CUPS-Authenticate-Job.",
                    );
                    return;
                }
                if existing
                    .reasons
                    .iter()
                    .any(|r| r == "job-data-insufficient")
                {
                    send_status(
                        &mut outcome.response,
                        status::ERROR_NOT_POSSIBLE,
                        "Job is awaiting document data; use Send-Document or Close-Job.",
                    );
                    return;
                }
                if existing.reasons.iter().any(|r| r == "hold-new-jobs") && !ctx.is_system_admin() {
                    send_status(
                        &mut outcome.response,
                        status::ERROR_FORBIDDEN,
                        "Only administrators may release jobs held by Hold-New-Jobs.",
                    );
                    return;
                }
            }
        }

        let Some(j) = jobs.get_mut(id) else {
            send_status(
                &mut outcome.response,
                status::ERROR_NOT_FOUND,
                "Job not found.",
            );
            return;
        };
        for a in &job_group_attrs {
            match a.name.as_str().as_ref() {
                "job-name" => {
                    if let Some(t) = attr_text(a) {
                        j.title = t;
                    }
                }
                "job-priority" => {
                    if let Some(p) = attr_int(a) {
                        j.priority = p.clamp(1, 100) as i32;
                    }
                }
                "copies" => {
                    if let Some(c) = attr_int(a) {
                        j.copies = c as i32;
                    }
                }
                "job-hold-until" => {
                    if let Some(h) = attr_text(a) {
                        if h == "no-hold" {
                            j.hold_until = None;
                            if j.state == JobState::PendingHeld && !j.files.is_empty() {
                                j.state = JobState::Pending;
                                j.reasons = vec!["none".into()];
                            }
                        } else {
                            j.hold_until = Some(h);
                            if j.state == JobState::Pending {
                                j.state = JobState::PendingHeld;
                                j.reasons.retain(|r| r != "none");
                                if !j.reasons.iter().any(|r| r == "job-hold-until-specified") {
                                    j.reasons.push("job-hold-until-specified".into());
                                }
                            } else if j.state == JobState::PendingHeld
                                && !j.reasons.iter().any(|r| r == "job-hold-until-specified")
                            {
                                j.reasons.retain(|r| r != "none");
                                j.reasons.push("job-hold-until-specified".into());
                            }
                        }
                    }
                }
                _ => {}
            }
            j.attrs.retain(|e| e.name != a.name);
            j.attrs.push(a.clone());
        }
        for (k, v) in extract_job_options(&job_group_attrs) {
            j.options.insert(k, v);
        }
        if let Err(e) = j.save(&ctx.request_root) {
            ctx.report_persist_error(&format!("c{:05}", j.id), &e);
        }
        j.clone()
    };

    ctx.event_with_state(
        events::Event::JobConfigChanged,
        Some(&dest),
        Some(id),
        Some(saved_job.state as i32),
        Some(saved_job.title.clone()),
        format!("Job {id} attributes modified."),
    );
    ctx.audit(
        "Set-Job-Attributes",
        Some(&format!("job/{id}")),
        "allowed",
        "attributes updated",
    );
    outcome.response.code = status::OK;
    add_job_group(
        &mut outcome.response,
        &saved_job,
        ctx,
        &requested_attrs(req),
        &policy,
    );
}

/// `CUPS-Authenticate-Job` (0x400e) — authenticate & release held job.
pub fn cups_authenticate_job(
    req: &IppMessage,
    outcome: &mut DispatchOutcome,
    ctx: &Ctx<'_>,
    uri_attr: Option<&Attribute>,
) {
    let Some((id, dest, policy)) =
        lookup_and_authorize_job(req, outcome, ctx, uri_attr, op::CUPS_AUTHENTICATE_JOB)
    else {
        return;
    };

    let Some(saved_job) = mutate_job_entry(ctx, id, outcome, |j, outcome| {
        if j.state.is_final() {
            send_status(
                &mut outcome.response,
                status::ERROR_NOT_POSSIBLE,
                "Cannot authenticate a completed job.",
            );
            return false;
        }
        if let Some(auth_info) = req.find(tags::OPERATION, "auth-info") {
            let count = auth_info.values.len();
            j.options
                .insert("auth-info-provided".into(), count.to_string());
        }
        j.reasons.retain(|r| r != "cups-held-for-authentication");
        if j.state == JobState::PendingHeld && !j.files.is_empty() && j.hold_until.is_none() {
            j.state = JobState::Pending;
            if j.reasons.is_empty() {
                j.reasons.push("none".into());
            }
        }
        true
    }) else {
        return;
    };

    ctx.event_with_state(
        events::Event::JobStateChanged,
        Some(&dest),
        Some(id),
        Some(saved_job.state as i32),
        Some(saved_job.title.clone()),
        format!("Job {id} authenticated."),
    );
    ctx.audit(
        "CUPS-Authenticate-Job",
        Some(&format!("job/{id}")),
        "allowed",
        "authenticated",
    );
    outcome.response.code = status::OK;
    add_job_group(
        &mut outcome.response,
        &saved_job,
        ctx,
        &requested_attrs(req),
        &policy,
    );
}

/// Validate `job-printer-uri` destination for `CUPS-Move-Job` (existence,
/// destination `op_policy`, accepting state, and per-printer `AllowUser`/`DenyUser`).
fn resolve_move_target(
    req: &IppMessage,
    outcome: &mut DispatchOutcome,
    ctx: &Ctx<'_>,
    owner: Option<&str>,
) -> Option<Printer> {
    let target_uri = req
        .groups
        .iter()
        .find(|g| g.tag == tags::JOB)
        .and_then(|g| g.find("job-printer-uri"))
        .or_else(|| req.find(tags::OPERATION, "job-printer-uri"))
        .and_then(attr_text);
    let Some(target_uri) = target_uri else {
        send_status(
            &mut outcome.response,
            status::ERROR_BAD_REQUEST,
            "Missing job-printer-uri.",
        );
        return None;
    };
    let target_printer = {
        let registry = ctx.reg();
        let Some((p, _)) = registry.validate_dest(&target_uri) else {
            send_status(
                &mut outcome.response,
                status::ERROR_NOT_FOUND,
                "Destination printer does not exist.",
            );
            return None;
        };
        p.clone()
    };
    let target_policy = ctx.effective_policy_name(Some(&target_printer)).to_string();
    if !authorize_op(
        ctx,
        outcome,
        &target_policy,
        op::CUPS_MOVE_JOB,
        owner,
        Some(&target_printer.name),
    ) {
        return None;
    }
    if !target_printer.accepting {
        send_status(
            &mut outcome.response,
            status::ERROR_NOT_ACCEPTING_JOBS,
            "Destination printer is not accepting jobs.",
        );
        return None;
    }
    if !enforce_printer_user_allowed(ctx, outcome, &target_printer, op::CUPS_MOVE_JOB) {
        return None;
    }
    Some(target_printer)
}

/// Verify that all document formats in `job` are supported by `target` (`BUG-66`).
fn job_formats_supported_by(target: &Printer, ctx: &Ctx<'_>, job: &Job) -> Result<(), String> {
    if !format_supported(target, ctx, &job.format) {
        return Err(job.format.clone());
    }
    for f in &job.files {
        if !format_supported(target, ctx, &f.format) {
            return Err(f.format.clone());
        }
    }
    Ok(())
}

/// `CUPS-Move-Job` (0x400d) — moves either a single job (`job-id` / `job-uri`)
/// or ALL active non-processing jobs from a source printer/class (`printer-uri`
/// without `job-id`, CUPS `Move-All-Jobs` semantics) to `job-printer-uri`,
/// enforcing destination quotas, `format_supported`, `Hold-New-Jobs`, and
/// source ACL (`BUG-66`, `BUG-63`).
pub fn cups_move_job(
    req: &IppMessage,
    outcome: &mut DispatchOutcome,
    ctx: &Ctx<'_>,
    uri_attr: Option<&Attribute>,
) {
    // Authorize BEFORE validating destination existence/accepting state so
    // anonymous callers cannot probe destination queues.
    if job_id(req, uri_attr).is_some() {
        let Some((src_job, _src_policy)) =
            read_authorized_job(req, outcome, ctx, uri_attr, op::CUPS_MOVE_JOB)
        else {
            return;
        };
        let id = src_job.id;
        let old_dest = src_job.dest.clone();
        let Some(target_printer) = resolve_move_target(req, outcome, ctx, Some(&src_job.username))
        else {
            return;
        };
        let target_dest = target_printer.name.clone();
        let target_policy = ctx.effective_policy_name(Some(&target_printer)).to_string();

        if let Err(bad_fmt) = job_formats_supported_by(&target_printer, ctx, &src_job) {
            send_status(
                &mut outcome.response,
                status::ERROR_DOCUMENT_FORMAT_NOT_SUPPORTED,
                format!("Destination does not support document-format \"{bad_fmt}\"."),
            );
            return;
        }

        let saved_job = {
            let mut jobs = ctx.jobs_write();
            let Some(existing) = jobs.get(id) else {
                send_status(
                    &mut outcome.response,
                    status::ERROR_NOT_FOUND,
                    "Job not found.",
                );
                return;
            };
            if existing.state.is_final() || existing.state == JobState::Processing {
                send_status(
                    &mut outcome.response,
                    status::ERROR_NOT_POSSIBLE,
                    "Cannot move a completed or processing job.",
                );
                return;
            }
            if let Err(bad_fmt) = job_formats_supported_by(&target_printer, ctx, existing) {
                send_status(
                    &mut outcome.response,
                    status::ERROR_DOCUMENT_FORMAT_NOT_SUPPORTED,
                    format!("Destination does not support document-format \"{bad_fmt}\"."),
                );
                return;
            }
            if let Err((code, msg)) =
                check_move_destination_quotas_locked(ctx, &jobs, &target_printer, &[id])
            {
                send_status(&mut outcome.response, code, msg);
                return;
            }
            let Some(j) = jobs.get_mut(id) else {
                send_status(
                    &mut outcome.response,
                    status::ERROR_NOT_FOUND,
                    "Job not found.",
                );
                return;
            };
            j.dest.clone_from(&target_dest);
            if printer_holds_new_jobs(&target_printer) && j.state == JobState::Pending {
                j.state = JobState::PendingHeld;
                j.hold_until = Some("indefinite".into());
                j.reasons = vec!["hold-new-jobs".into()];
            }
            if let Err(e) = j.save(&ctx.request_root) {
                ctx.report_persist_error(&format!("c{:05}", j.id), &e);
            }
            j.clone()
        };

        ctx.event_with_state(
            events::Event::JobConfigChanged,
            Some(&target_dest),
            Some(id),
            Some(saved_job.state as i32),
            Some(saved_job.title.clone()),
            format!("Job {id} moved from {old_dest} to {target_dest}."),
        );
        ctx.audit(
            "CUPS-Move-Job",
            Some(&format!("job/{id}")),
            "allowed",
            format!("{old_dest} -> {target_dest}"),
        );
        outcome.response.code = status::OK;
        // BUG-66: Redact/format response using TARGET destination's policy.
        add_job_group(
            &mut outcome.response,
            &saved_job,
            ctx,
            &requested_attrs(req),
            &target_policy,
        );
        return;
    }

    // Move-All-Jobs: move all movable jobs from source `printer-uri` to `target_printer`.
    let Some(src_uri) = uri_attr.and_then(attr_text) else {
        send_status(
            &mut outcome.response,
            status::ERROR_BAD_REQUEST,
            "Missing \"printer-uri\" attribute.",
        );
        return;
    };
    let src_printer = {
        let registry = ctx.reg();
        let Some((p, _)) = registry.validate_dest(&src_uri) else {
            drop(registry);
            let policy = ctx.effective_policy_for_dest(None);
            if !authorize_op(
                ctx,
                outcome,
                &policy,
                op::CUPS_MOVE_JOB,
                None,
                Some(&src_uri),
            ) {
                return;
            }
            send_status(
                &mut outcome.response,
                status::ERROR_NOT_FOUND,
                "Source printer does not exist.",
            );
            return;
        };
        p.clone()
    };
    let src_dest = src_printer.name.clone();
    let policy = ctx.effective_policy_name(Some(&src_printer)).to_string();
    if !authorize_op(
        ctx,
        outcome,
        &policy,
        op::CUPS_MOVE_JOB,
        None,
        Some(&src_dest),
    ) {
        return;
    }
    if !enforce_printer_user_allowed(ctx, outcome, &src_printer, op::CUPS_MOVE_JOB) {
        return;
    }
    let Some(target_printer) = resolve_move_target(req, outcome, ctx, None) else {
        return;
    };
    let target_dest = target_printer.name.clone();

    let mut src_dests = vec![src_dest.clone()];
    if src_printer.is_class() {
        for m in &src_printer.members {
            if !src_dests.iter().any(|d| d == m) {
                src_dests.push(m.clone());
            }
        }
    }

    let mut moved_ids = Vec::new();
    {
        let mut jobs = ctx.jobs_write();
        let candidate_ids: Vec<i32> = jobs
            .by_id
            .values()
            .filter(|j| {
                src_dests.iter().any(|d| d == &j.dest)
                    && !j.state.is_final()
                    && j.state != JobState::Processing
            })
            .map(|j| j.id)
            .collect();

        for &jid in &candidate_ids {
            if let Some(j) = jobs.by_id.get(&jid) {
                if let Err(bad_fmt) = job_formats_supported_by(&target_printer, ctx, j) {
                    send_status(
                        &mut outcome.response,
                        status::ERROR_DOCUMENT_FORMAT_NOT_SUPPORTED,
                        format!("Destination does not support document-format \"{bad_fmt}\"."),
                    );
                    return;
                }
            }
        }
        if let Err((code, msg)) =
            check_move_destination_quotas_locked(ctx, &jobs, &target_printer, &candidate_ids)
        {
            send_status(&mut outcome.response, code, msg);
            return;
        }

        let target_holds_new = printer_holds_new_jobs(&target_printer);
        for jid in candidate_ids {
            if let Some(j) = jobs.by_id.get_mut(&jid) {
                j.dest.clone_from(&target_dest);
                if target_holds_new && j.state == JobState::Pending {
                    j.state = JobState::PendingHeld;
                    j.hold_until = Some("indefinite".into());
                    j.reasons = vec!["hold-new-jobs".into()];
                }
                if let Err(e) = j.save(&ctx.request_root) {
                    ctx.report_persist_error(&format!("c{:05}", j.id), &e);
                }
                moved_ids.push((j.id, j.state as i32, j.title.clone()));
            }
        }
    }
    for (jid, state, title) in &moved_ids {
        ctx.event_with_state(
            events::Event::JobConfigChanged,
            Some(&target_dest),
            Some(*jid),
            Some(*state),
            Some(title.clone()),
            format!("Job {jid} moved from {src_dest} to {target_dest}."),
        );
    }
    ctx.audit(
        "CUPS-Move-Job",
        Some(&src_dest),
        "allowed",
        format!("moved {} job(s) to {target_dest}", moved_ids.len()),
    );
    outcome.response.code = status::OK;
}

/// `Get-Job-Attributes` (0x0009).
pub fn get_job_attributes(
    req: &IppMessage,
    outcome: &mut DispatchOutcome,
    ctx: &Ctx<'_>,
    uri_attr: Option<&Attribute>,
) {
    let Some((job, policy)) =
        read_authorized_job(req, outcome, ctx, uri_attr, op::GET_JOB_ATTRIBUTES)
    else {
        return;
    };
    outcome.response.code = status::OK;
    add_job_group(
        &mut outcome.response,
        &job,
        ctx,
        &requested_attrs(req),
        &policy,
    );
}

/// `CUPS-Get-Document` (0x4027) — strictly authorized (`@OWNER`/`@SYSTEM`),
/// reads spool file with `O_NOFOLLOW`.
pub fn get_document(
    req: &IppMessage,
    outcome: &mut DispatchOutcome,
    ctx: &Ctx<'_>,
    uri_attr: Option<&Attribute>,
) {
    let Some((job, policy)) =
        read_authorized_job(req, outcome, ctx, uri_attr, op::CUPS_GET_DOCUMENT)
    else {
        return;
    };
    let id = job.id;
    let num = req
        .find(tags::OPERATION, "document-number")
        .and_then(attr_int)
        .unwrap_or(1)
        .max(1) as u32;

    let Some(file) = job.files.iter().find(|f| f.num == num) else {
        send_status(
            &mut outcome.response,
            status::ERROR_NOT_FOUND,
            "Document number does not exist.",
        );
        return;
    };
    let path = Job::data_path(&ctx.request_root, id, num);
    match read_file_nofollow_bounded(&path, ctx.max_decompressed_size) {
        Ok(bytes) => {
            outcome.response.document = bytes;
            outcome.response.code = status::OK;
            let g = outcome.response.group_mut(tags::OPERATION);
            g.attributes.push(Attribute::new(
                "document-format",
                tags::MIMETYPE,
                vec![Value::MimeMediaType(file.format.as_str().into())],
            ));
            add_job_group(
                &mut outcome.response,
                &job,
                ctx,
                &requested_attrs(req),
                &policy,
            );
        }
        Err(e) => {
            send_status(
                &mut outcome.response,
                status::ERROR_NOT_FOUND,
                format!("Cannot open document: {e}"),
            );
        }
    }
}

/// `Get-Documents` (0x0035) and `Get-Document-Attributes` (0x0034).
pub fn get_documents(
    req: &IppMessage,
    outcome: &mut DispatchOutcome,
    ctx: &Ctx<'_>,
    uri_attr: Option<&Attribute>,
) {
    let Some((job, policy)) = read_authorized_job(req, outcome, ctx, uri_attr, req.code) else {
        return;
    };
    let id = job.id;
    let only = req
        .find(tags::OPERATION, "document-number")
        .and_then(attr_int)
        .map(|n| n as u32);
    if req.code == op::GET_DOCUMENT_ATTRIBUTES && only.is_none() {
        send_status(
            &mut outcome.response,
            status::ERROR_BAD_REQUEST,
            "Missing \"document-number\" attribute.",
        );
        return;
    }
    let mut found = false;
    let scheme = if ctx.is_encrypted { "ipps" } else { "ipp" };
    for f in &job.files {
        if let Some(n) = only {
            if f.num != n {
                continue;
            }
        }
        found = true;
        let g = outcome.response.new_group_mut(tags::DOCUMENT);
        let mut push = |name: &str, tag: u8, v: Value| {
            g.attributes.push(Attribute::new(name, tag, vec![v]));
        };
        push(
            "document-number",
            tags::INTEGER,
            Value::Integer(f.num as i32),
        );
        push(
            "document-format",
            tags::MIMETYPE,
            Value::MimeMediaType(f.format.as_str().into()),
        );
        if !should_redact_job_attr(ctx, &policy, &job.username, "document-name")
            && !should_redact_job_attr(ctx, &policy, &job.username, "job-name")
        {
            push(
                "document-name",
                tags::NAME,
                Value::Name(f.name.as_str().into()),
            );
        }
        push(
            "document-uri",
            tags::URI,
            Value::Uri(
                format!(
                    "{scheme}://{}:{}/jobs/{}/documents/{}",
                    ctx.hostname, ctx.port, id, f.num
                )
                .into(),
            ),
        );
        push("document-job-id", tags::INTEGER, Value::Integer(id));
        push("copies", tags::INTEGER, Value::Integer(job.copies));
        push(
            "document-k-octets",
            tags::INTEGER,
            Value::Integer(f.size.div_ceil(1024) as i32),
        );
    }
    if !found {
        send_status(
            &mut outcome.response,
            status::ERROR_NOT_FOUND,
            "Document not found.",
        );
        return;
    }
    outcome.response.code = status::OK;
}

/// `Cancel-Document` (0x0033) — real document cancellation & spool cleanup.
pub fn cancel_document(
    req: &IppMessage,
    outcome: &mut DispatchOutcome,
    ctx: &Ctx<'_>,
    uri_attr: Option<&Attribute>,
) {
    let Some((id, dest, _)) =
        lookup_and_authorize_job(req, outcome, ctx, uri_attr, op::CANCEL_DOCUMENT)
    else {
        return;
    };
    let Some(doc_num) = req
        .find(tags::OPERATION, "document-number")
        .and_then(attr_int)
        .filter(|&n| n >= 1)
        .map(|n| n as u32)
    else {
        send_status(
            &mut outcome.response,
            status::ERROR_BAD_REQUEST,
            "Missing or invalid \"document-number\" attribute.",
        );
        return;
    };

    let mut job_canceled = false;
    let Some(saved_job) = mutate_job_entry(ctx, id, outcome, |j, outcome| {
        if j.state.is_final() || j.state == JobState::Processing {
            send_status(
                &mut outcome.response,
                status::ERROR_NOT_POSSIBLE,
                "Cannot cancel document of a completed or processing job.",
            );
            return false;
        }
        let before = j.files.len();
        j.files.retain(|f| f.num != doc_num);
        if j.files.len() == before {
            send_status(
                &mut outcome.response,
                status::ERROR_NOT_FOUND,
                "Document not found.",
            );
            return false;
        }
        let _ = std::fs::remove_file(Job::data_path(&ctx.request_root, id, doc_num));
        if let Some(first) = j.files.first() {
            j.format.clone_from(&first.format);
        } else if j.reasons.iter().any(|r| r == "job-data-insufficient") {
            // Job is still open for `Send-Document` — stay `PendingHeld`.
            j.state = JobState::PendingHeld;
        } else {
            // BUG-31: Never leave a `Pending` job with 0 documents; cancel it cleanly.
            j.state = JobState::Canceled;
            j.reasons = vec!["job-canceled-by-user".into()];
            j.completed_at = Some(now_secs());
            job_canceled = true;
        }
        true
    }) else {
        return;
    };

    if job_canceled {
        // BUG-33: Emit `JobCompleted` BEFORE scheduling job-subscription expiry.
        ctx.event_with_state(
            events::Event::JobCompleted,
            Some(&dest),
            Some(id),
            Some(JobState::Canceled as i32),
            Some(saved_job.title.clone()),
            format!("Job {id} canceled after last document {doc_num} was canceled."),
        );
        ctx.notify_cancel_job(id);
    } else {
        ctx.event_with_state(
            events::Event::JobConfigChanged,
            Some(&dest),
            Some(id),
            Some(saved_job.state as i32),
            Some(saved_job.title.clone()),
            format!("Document {doc_num} of job {id} canceled."),
        );
    }
    ctx.audit(
        "Cancel-Document",
        Some(&format!("job/{id}/doc/{doc_num}")),
        "allowed",
        "canceled",
    );
    outcome.response.code = status::OK;
}

/// `Set-Document-Attributes` (0x0037) — strictly limited to `document-name` and
/// `document-format`, rejects `Processing` jobs, and validates `document-format`
/// (`BUG-68`).
pub fn set_document_attributes(
    req: &IppMessage,
    outcome: &mut DispatchOutcome,
    ctx: &Ctx<'_>,
    uri_attr: Option<&Attribute>,
) {
    let Some((id, dest, _)) =
        lookup_and_authorize_job(req, outcome, ctx, uri_attr, op::SET_DOCUMENT_ATTRIBUTES)
    else {
        return;
    };
    let Some(doc_num) = req
        .find(tags::OPERATION, "document-number")
        .and_then(attr_int)
        .filter(|&n| n >= 1)
        .map(|n| n as u32)
    else {
        send_status(
            &mut outcome.response,
            status::ERROR_BAD_REQUEST,
            "Missing or invalid \"document-number\" attribute.",
        );
        return;
    };

    let doc_attrs: Vec<Attribute> = req
        .groups
        .iter()
        .filter(|g| g.tag == tags::DOCUMENT)
        .flat_map(|g| g.attributes.iter().cloned())
        .collect();

    // BUG-68: Only `document-name` and `document-format` are persisted per
    // document; reject `copies`/`media`/`sides` and other attributes instead of
    // silently dropping them.
    let mut not_settable = Vec::new();
    for a in &doc_attrs {
        let name = a.name.as_str();
        if !matches!(name.as_ref(), "document-name" | "document-format") {
            not_settable.push(Attribute::new(
                name.as_ref(),
                tags::NOTSETTABLE,
                vec![Value::NotSettable],
            ));
        }
    }
    if !not_settable.is_empty() {
        for a in not_settable {
            outcome.response.push(tags::UNSUPPORTED_GROUP, a);
        }
        send_status(
            &mut outcome.response,
            status::ERROR_ATTRIBUTES_NOT_SETTABLE,
            "One or more document attributes are not settable.",
        );
        return;
    }

    let mut new_name: Option<String> = None;
    let mut new_format: Option<String> = None;
    for a in &doc_attrs {
        match a.name.as_str().as_ref() {
            "document-name" => {
                let Some(v) = attr_text(a) else {
                    send_status(
                        &mut outcome.response,
                        status::ERROR_BAD_REQUEST,
                        "Bad \"document-name\" value.",
                    );
                    return;
                };
                new_name = Some(v);
            }
            "document-format" => {
                let Some(v) = attr_text(a) else {
                    send_status(
                        &mut outcome.response,
                        status::ERROR_BAD_REQUEST,
                        "Bad \"document-format\" value.",
                    );
                    return;
                };
                new_format = Some(v);
            }
            _ => {}
        }
    }

    let dest_printer = ctx.reg().find(&dest).cloned();
    let mut resolved_filetype: Option<String> = None;
    if let Some(ref fmt) = new_format {
        if let Some(ref p) = dest_printer {
            if !format_supported(p, ctx, fmt) {
                send_status(
                    &mut outcome.response,
                    status::ERROR_DOCUMENT_FORMAT_NOT_SUPPORTED,
                    format!("Unsupported document-format \"{fmt}\"."),
                );
                return;
            }
        }
        if fmt.eq_ignore_ascii_case("application/octet-stream") {
            let path = Job::data_path(&ctx.request_root, id, doc_num);
            resolved_filetype = Some(sniff(ctx.mime, &path, fmt));
        } else {
            resolved_filetype = Some(fmt.clone());
        }
    }

    if mutate_job_entry(ctx, id, outcome, |j, outcome| {
        if j.state.is_final() || j.state == JobState::Processing {
            send_status(
                &mut outcome.response,
                status::ERROR_NOT_POSSIBLE,
                "Cannot modify document of a completed or processing job.",
            );
            return false;
        }
        let Some(file) = j.files.iter_mut().find(|f| f.num == doc_num) else {
            send_status(
                &mut outcome.response,
                status::ERROR_NOT_FOUND,
                "Document not found.",
            );
            return false;
        };
        if let Some(ref v) = new_name {
            file.name.clone_from(v);
        }
        if let Some(ref v) = new_format {
            file.format.clone_from(v);
            if let Some(ref ft) = resolved_filetype {
                file.filetype.clone_from(ft);
            }
        }
        if let Some(first) = j.files.first() {
            j.format.clone_from(&first.format);
        }
        true
    })
    .is_none()
    {
        return;
    }

    ctx.event_with_state(
        events::Event::JobConfigChanged,
        Some(&dest),
        Some(id),
        None,
        None,
        format!("Document {doc_num} of job {id} updated."),
    );
    ctx.audit(
        "Set-Document-Attributes",
        Some(&format!("job/{id}/doc/{doc_num}")),
        "allowed",
        "updated",
    );
    outcome.response.code = status::OK;
}
