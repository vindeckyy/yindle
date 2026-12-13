#![no_main]
//! Run the `cupsFileGetConf` lexer, both no-DNS config parsers (`cupsd.conf` under
//! `FatalErrors::CONFIG` and `FatalErrors::NONE`, plus `cups-files.conf`), and the
//! Wave-1 security config auditor (`audit_config` and `audit_readers_no_dns`) over
//! arbitrary bytes; a panic or live DNS stall is a bug.

use std::io::Cursor;

use cups_config::FatalErrors;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // Lexer alone.
    for line in cups_config::conf_lines(data) {
        let _ = line;
    }

    // Full no-DNS parsers across both default FatalErrors::CONFIG and FatalErrors::NONE
    // recovery paths (never performs live getaddrinfo/DNS queries).
    let (cupsd_strict, _diags_strict) =
        cups_config::parse_cupsd_conf_no_dns(Cursor::new(data), "fuzz");
    let (cupsd_nonfatal, _diags_nonfatal) = cups_config::parse_cupsd_conf_with_resolver(
        Cursor::new(data),
        "fuzz",
        FatalErrors::NONE,
        &cups_config::no_dns_resolver,
    );
    let (files, _fatal, _fdiags) =
        cups_config::parse_cups_files_conf(Cursor::new(data), "fuzz", "/tmp");

    // In-memory security audit engine + summary rendering on both strict and non-fatal parses.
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

    // Reader-based security audit without DNS or NSS lookups. Split on NUL when
    // present so `cupsd.conf` and `cups-files.conf` can mutate independently.
    let (cupsd_bytes, files_bytes) = match data.iter().position(|&b| b == 0) {
        Some(pos) => (&data[..pos], &data[pos + 1..]),
        None => (data, data),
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

    // Prohibited / valid environment variable matchers.
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = cups_config::is_prohibited_env(text);
        let _ = cups_config::is_valid_env_name(text);
    }
});
