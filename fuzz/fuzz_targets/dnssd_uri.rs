#![no_main]
//! Fuzz `dnssd`: `parse_dnssd_uri`, `percent_decode`, `service_matches`,
//! `format_ipp_uri`, and pure in-memory TXT/subtype/PDL builders — especially
//! multi-byte UTF-8 slice boundary safety, wide-area non-`.local` domains, and
//! case-insensitive prefix/suffix matching.

use dnssd::{
    build_txt_record_for, default_urf, effective_pdl, format_ipp_uri, parse_dnssd_uri,
    parse_subtypes, pdl_from_mime_types, percent_decode, service_matches, service_regtype,
    service_regtypes, ParsedDnssdUri, SharedPrinter,
};
use libfuzzer_sys::fuzz_target;

fn verify_parsed(parsed: &ParsedDnssdUri, fuzz_fullname: &str, fuzz_uuid: &str) {
    assert!(!parsed.instance.is_empty());
    assert!(parsed.regtype == "_ipp._tcp.local." || parsed.regtype == "_ipps._tcp.local.");
    assert_eq!(parsed.secure, parsed.regtype == "_ipps._tcp.local.");
    assert!(!parsed.domain.is_empty() && parsed.domain.ends_with('.'));
    if let Some(rp) = &parsed.resource_path {
        assert!(!rp.is_empty() && !rp.starts_with('/'));
    }

    // Self-match invariants against exact reconstructed service fullname using
    // `parsed.service_type()` so wide-area non-`.local` domains match cleanly.
    let service_type = parsed.service_type();
    assert!(service_type.ends_with(&parsed.domain));
    let exact_fullname = format!("{}.{}", parsed.instance, service_type);
    match &parsed.uuid {
        None => {
            assert!(service_matches(parsed, &exact_fullname, None));
        }
        Some(u) => {
            // Missing TXT UUID must fail when the URI demands a UUID.
            assert!(!service_matches(parsed, &exact_fullname, None));
            // Unless the decoded UUID itself begins with another nested `urn:uuid:` prefix,
            // both bare and `urn:uuid:`-prefixed TXT values must match.
            if !(u.len() >= 9 && u.as_bytes()[..9].eq_ignore_ascii_case(b"urn:uuid:")) {
                assert!(service_matches(parsed, &exact_fullname, Some(u)));
                let urn = format!("urn:uuid:{u}");
                assert!(service_matches(parsed, &exact_fullname, Some(&urn)));
            }
        }
    }

    // Arbitrary UTF-8 fullname & TXT UUID inputs must never panic.
    let _ = service_matches(parsed, fuzz_fullname, None);
    let _ = service_matches(parsed, fuzz_fullname, Some(fuzz_uuid));
}

fn verify_format_ipp_uri(secure: bool, host: &str, port: u16, rp: &str) {
    // Port 0 and empty hosts must always be rejected.
    assert!(format_ipp_uri(secure, host, 0, rp).is_none());
    assert!(format_ipp_uri(secure, "", port.max(1), rp).is_none());

    let rp_has_forbidden = rp
        .bytes()
        .any(|b| b < 0x20 || b == 0x7f || b == b'?' || b == b'#');
    if rp_has_forbidden {
        assert!(format_ipp_uri(secure, "printer.local.", 631, rp).is_none());
    }

    if let Some(uri) = format_ipp_uri(secure, host, port, rp) {
        let prefix = if secure { "ipps://" } else { "ipp://" };
        assert!(uri.starts_with(prefix));
        assert!(!uri
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || b == b'?' || b == b'#'));
    }
}

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);

    // 1. Direct percent_decode invariants on arbitrary UTF-8 / malformed %XX sequences.
    let decoded = percent_decode(&text);
    assert_eq!(percent_decode("%+A%+D%+0%-1%ZZ"), "%+A%+D%+0%-1%ZZ");
    if !text.contains('%') && std::str::from_utf8(data).is_ok() {
        assert_eq!(decoded, text);
    }

    // Split input into up to 3 parts for URI / fullname / TXT UUID fuzzing.
    let mut parts = text.splitn(3, '\0');
    let p0 = parts.next().unwrap_or("");
    let p1 = parts.next().unwrap_or(p0);
    let p2 = parts.next().unwrap_or(p1);

    let signed_probe = format!("%+A{p0}%+0");
    let signed_decoded = percent_decode(&signed_probe);
    assert!(signed_decoded.starts_with("%+A"));
    assert!(signed_decoded.ends_with("%+0"));

    // 2. Direct parse_dnssd_uri on raw input (exercises UTF-8 boundaries on prefix/suffix).
    if let Some(parsed) = parse_dnssd_uri(&text) {
        verify_parsed(&parsed, p1, p2);
    }
    if let Some(parsed) = parse_dnssd_uri(p0) {
        verify_parsed(&parsed, p1, p2);
    }

    // 3. Synthesized dnssd:// variants (mDNS .local, bare regtype, and wide-area domain).
    let synth_ipp = format!("dnssd://{p0}._ipp._tcp.local./{p1}?uuid={p2}");
    if let Some(parsed) = parse_dnssd_uri(&synth_ipp) {
        verify_parsed(&parsed, p1, p2);
    }
    let synth_ipps = format!("dnssd://{p0}._ipps._tcp/?uuid=urn:uuid:{p2}");
    if let Some(parsed) = parse_dnssd_uri(&synth_ipps) {
        verify_parsed(&parsed, p1, p2);
    }
    let synth_wide_area = format!("dnssd://{p0}._ipps._tcp.corp.example./{p1}?uuid={p2}");
    if let Some(parsed) = parse_dnssd_uri(&synth_wide_area) {
        verify_parsed(&parsed, p1, p2);
    }

    // 4. format_ipp_uri invariants across fuzzed host, port, and resource path.
    let port = u16::from_be_bytes([
        data.first().copied().unwrap_or(0),
        data.get(1).copied().unwrap_or(0),
    ]);
    verify_format_ipp_uri(false, p0, port, p1);
    verify_format_ipp_uri(true, p0, 631, p1);

    // 5. Pure in-memory DNS-SD helpers (subtypes, PDL, URF, TXT record construction).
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
});
