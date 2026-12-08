//! Minimal, strict ASN.1 DER X.509 certificate metadata parser.
//!
//! Extracts validity (`notBefore`/`notAfter`), serial number, self-issued/DN
//! shape, and `BasicConstraints` `cA` status in pure safe Rust with no extra
//! external dependencies.

use std::io;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const TAG_BOOLEAN: u8 = 0x01;
const TAG_INTEGER: u8 = 0x02;
const TAG_BIT_STRING: u8 = 0x03;
const TAG_OCTET_STRING: u8 = 0x04;
const TAG_OID: u8 = 0x06;
const TAG_UTC_TIME: u8 = 0x17;
const TAG_GENERALIZED_TIME: u8 = 0x18;
const TAG_SEQUENCE: u8 = 0x30;
const TAG_SET: u8 = 0x31;
const TAG_CTX_VERSION: u8 = 0xA0;
const TAG_CTX_ISSUER_UID: u8 = 0x81;
const TAG_CTX_SUBJECT_UID: u8 = 0x82;
const TAG_CTX_EXTENSIONS: u8 = 0xA3;

/// OID `2.5.4.3` (`id-at-commonName`).
const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
/// OID `2.5.29.19` (`id-ce-basicConstraints`).
const OID_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13];
/// OID `2.5.29.35` (`id-ce-authorityKeyIdentifier`).
const OID_AUTHORITY_KEY_ID: &[u8] = &[0x55, 0x1d, 0x23];

/// X.509 certificate validity window (`notBefore` ..= `notAfter`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CertValidity {
    /// Start of the certificate validity period (`notBefore`).
    pub not_before: SystemTime,
    /// End of the certificate validity period (`notAfter`).
    pub not_after: SystemTime,
}

impl CertValidity {
    /// Returns `true` when `now` falls within `[not_before, not_after]` (inclusive)
    /// and the window itself is well-ordered (`not_before <= not_after`).
    #[must_use]
    pub fn is_valid_at(&self, now: SystemTime) -> bool {
        self.not_before <= self.not_after && now >= self.not_before && now <= self.not_after
    }

    /// Returns `true` when `now` is strictly after `not_after`.
    #[must_use]
    pub fn is_expired_at(&self, now: SystemTime) -> bool {
        now > self.not_after
    }

    /// Returns `true` when `now` is strictly before `not_before`.
    #[must_use]
    pub fn is_not_yet_valid_at(&self, now: SystemTime) -> bool {
        now < self.not_before
    }

    /// Format `not_before` as UTC RFC 3339 (`YYYY-MM-DDTHH:MM:SSZ`).
    #[must_use]
    pub fn not_before_rfc3339(&self) -> String {
        format_system_time_rfc3339(self.not_before)
    }

    /// Format `not_after` as UTC RFC 3339 (`YYYY-MM-DDTHH:MM:SSZ`).
    #[must_use]
    pub fn not_after_rfc3339(&self) -> String {
        format_system_time_rfc3339(self.not_after)
    }
}

/// Parsed security-relevant fields from a DER-encoded X.509 certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedCertInfo {
    pub(crate) validity: CertValidity,
    pub(crate) serial_der: Vec<u8>,
    pub(crate) is_self_issued: bool,
    pub(crate) is_ca: bool,
    pub(crate) cups_self_signed_profile: bool,
}

fn invalid_cert(msg: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("invalid X.509 DER: {msg}"),
    )
}

struct Tlv<'a> {
    tag: u8,
    value: &'a [u8],
    full: &'a [u8],
    rest: &'a [u8],
}

/// Read one ASN.1 DER TLV.
fn read_tlv(input: &[u8]) -> io::Result<Tlv<'_>> {
    let (&tag, after_tag) = input
        .split_first()
        .ok_or_else(|| invalid_cert("unexpected EOF reading tag"))?;
    let (&len_byte, after_len_byte) = after_tag
        .split_first()
        .ok_or_else(|| invalid_cert("unexpected EOF reading length"))?;

    let (len, header_len, body_start) = if len_byte < 0x80 {
        (usize::from(len_byte), 2usize, after_len_byte)
    } else {
        let count = usize::from(len_byte & 0x7f);
        if count == 0 || count > 4 || after_len_byte.len() < count {
            return Err(invalid_cert("invalid DER length encoding"));
        }
        let (len_bytes, rest) = after_len_byte.split_at(count);
        if len_bytes[0] == 0 {
            return Err(invalid_cert("non-minimal DER length"));
        }
        let mut len = 0usize;
        for &b in len_bytes {
            len = (len << 8) | usize::from(b);
        }
        if len < 0x80 {
            return Err(invalid_cert("non-minimal long-form DER length"));
        }
        (len, 2 + count, rest)
    };

    if body_start.len() < len {
        return Err(invalid_cert("truncated DER value"));
    }
    let (value, rest) = body_start.split_at(len);
    let full = &input[..header_len + len];
    Ok(Tlv {
        tag,
        value,
        full,
        rest,
    })
}

fn expect_tag(input: &[u8], expected: u8) -> io::Result<Tlv<'_>> {
    let tlv = read_tlv(input)?;
    if tlv.tag != expected {
        return Err(invalid_cert("unexpected ASN.1 tag"));
    }
    Ok(tlv)
}

/// Parse an X.509 certificate in DER format and extract its validity window,
/// serial number, self-issued status, subject DN shape, and `BasicConstraints` `cA`.
pub(crate) fn parse_cert_info(der: &[u8]) -> io::Result<ParsedCertInfo> {
    let cert_tlv = expect_tag(der, TAG_SEQUENCE)?;
    if !cert_tlv.rest.is_empty() {
        return Err(invalid_cert("trailing bytes after Certificate SEQUENCE"));
    }

    let tbs = expect_tag(cert_tlv.value, TAG_SEQUENCE)?;
    let sig_alg = expect_tag(tbs.rest, TAG_SEQUENCE)?;
    let sig_val = expect_tag(sig_alg.rest, TAG_BIT_STRING)?;
    if !sig_val.rest.is_empty() {
        return Err(invalid_cert("trailing fields in Certificate SEQUENCE"));
    }

    // Optional explicit [0] version (defaults to v1 = 0).
    let (version, mut tbs_rest) = if tbs.value.first() == Some(&TAG_CTX_VERSION) {
        let ver_wrap = expect_tag(tbs.value, TAG_CTX_VERSION)?;
        let ver = expect_tag(ver_wrap.value, TAG_INTEGER)?;
        if !ver.rest.is_empty() || ver.value.len() != 1 || ver.value[0] > 2 {
            return Err(invalid_cert("unsupported X.509 version"));
        }
        (ver.value[0], ver_wrap.rest)
    } else {
        (0u8, tbs.value)
    };

    // serialNumber INTEGER
    let serial = expect_tag(tbs_rest, TAG_INTEGER)?;
    if serial.value.is_empty() {
        return Err(invalid_cert("empty serialNumber"));
    }
    tbs_rest = serial.rest;

    // signature AlgorithmIdentifier
    tbs_rest = expect_tag(tbs_rest, TAG_SEQUENCE)?.rest;

    // issuer Name
    let issuer = expect_tag(tbs_rest, TAG_SEQUENCE)?;
    tbs_rest = issuer.rest;

    // validity Validity
    let validity_tlv = expect_tag(tbs_rest, TAG_SEQUENCE)?;
    let validity = parse_validity(validity_tlv.value)?;
    tbs_rest = validity_tlv.rest;

    // subject Name
    let subject = expect_tag(tbs_rest, TAG_SEQUENCE)?;
    let subject_has_only_cn = dn_has_only_common_name(subject.value)?;
    tbs_rest = subject.rest;

    // subjectPublicKeyInfo
    tbs_rest = expect_tag(tbs_rest, TAG_SEQUENCE)?.rest;

    // Optional issuerUniqueID [1] and subjectUniqueID [2] (v2/v3).
    if tbs_rest.first() == Some(&TAG_CTX_ISSUER_UID) {
        tbs_rest = expect_tag(tbs_rest, TAG_CTX_ISSUER_UID)?.rest;
    }
    if tbs_rest.first() == Some(&TAG_CTX_SUBJECT_UID) {
        tbs_rest = expect_tag(tbs_rest, TAG_CTX_SUBJECT_UID)?.rest;
    }

    // Optional explicit [3] extensions (v3 only).
    let (is_ca, has_authority_key_id) = if tbs_rest.first() == Some(&TAG_CTX_EXTENSIONS) {
        if version < 2 {
            return Err(invalid_cert("extensions present in non-v3 certificate"));
        }
        let ext_wrap = expect_tag(tbs_rest, TAG_CTX_EXTENSIONS)?;
        tbs_rest = ext_wrap.rest;
        parse_extensions(ext_wrap.value)?
    } else {
        (false, false)
    };

    if !tbs_rest.is_empty() {
        return Err(invalid_cert("trailing fields in TBSCertificate"));
    }

    let is_self_issued = issuer.full == subject.full;
    let cups_self_signed_profile =
        is_self_issued && !is_ca && subject_has_only_cn && !has_authority_key_id;

    Ok(ParsedCertInfo {
        validity,
        serial_der: serial.value.to_vec(),
        is_self_issued,
        is_ca,
        cups_self_signed_profile,
    })
}

fn dn_has_only_common_name(mut subject_body: &[u8]) -> io::Result<bool> {
    let mut saw_any = false;
    let mut all_cn = true;
    while !subject_body.is_empty() {
        let rdn = expect_tag(subject_body, TAG_SET)?;
        subject_body = rdn.rest;
        let mut rdn_set = rdn.value;
        while !rdn_set.is_empty() {
            let atv = expect_tag(rdn_set, TAG_SEQUENCE)?;
            rdn_set = atv.rest;
            let oid = expect_tag(atv.value, TAG_OID)?;
            saw_any = true;
            if oid.value != OID_COMMON_NAME {
                all_cn = false;
            }
        }
    }
    Ok(saw_any && all_cn)
}

fn parse_extensions(ext_wrap: &[u8]) -> io::Result<(bool, bool)> {
    let ext_list = expect_tag(ext_wrap, TAG_SEQUENCE)?;
    if !ext_list.rest.is_empty() {
        return Err(invalid_cert("trailing bytes in extensions wrapper"));
    }

    let mut exts = ext_list.value;
    let mut is_ca = false;
    let mut saw_basic_constraints = false;
    let mut has_authority_key_id = false;
    while !exts.is_empty() {
        let ext = expect_tag(exts, TAG_SEQUENCE)?;
        exts = ext.rest;

        let oid = expect_tag(ext.value, TAG_OID)?;
        let mut ext_rest = oid.rest;
        if ext_rest.first() == Some(&TAG_BOOLEAN) {
            let crit = expect_tag(ext_rest, TAG_BOOLEAN)?;
            if crit.value.len() != 1 || (crit.value[0] != 0x00 && crit.value[0] != 0xff) {
                return Err(invalid_cert("invalid BOOLEAN in extension critical flag"));
            }
            ext_rest = crit.rest;
        }
        let ext_val = expect_tag(ext_rest, TAG_OCTET_STRING)?;
        if !ext_val.rest.is_empty() {
            return Err(invalid_cert("trailing fields in X.509 Extension"));
        }

        if oid.value == OID_BASIC_CONSTRAINTS {
            if saw_basic_constraints {
                return Err(invalid_cert("duplicate BasicConstraints extension"));
            }
            saw_basic_constraints = true;
            is_ca = parse_basic_constraints_ca(ext_val.value)?;
        } else if oid.value == OID_AUTHORITY_KEY_ID {
            has_authority_key_id = true;
        }
    }
    Ok((is_ca, has_authority_key_id))
}

fn parse_basic_constraints_ca(ext_value: &[u8]) -> io::Result<bool> {
    let bc_tlv = expect_tag(ext_value, TAG_SEQUENCE)?;
    if !bc_tlv.rest.is_empty() {
        return Err(invalid_cert(
            "trailing bytes after BasicConstraints SEQUENCE",
        ));
    }
    let mut bc_seq = bc_tlv.value;
    let mut ca = false;
    if bc_seq.first() == Some(&TAG_BOOLEAN) {
        let ca_bool = expect_tag(bc_seq, TAG_BOOLEAN)?;
        if ca_bool.value.len() != 1 {
            return Err(invalid_cert("invalid BasicConstraints cA BOOLEAN length"));
        }
        ca = match ca_bool.value[0] {
            0x00 => false,
            0xff => true,
            _ => {
                return Err(invalid_cert(
                    "non-canonical DER BOOLEAN in BasicConstraints",
                ))
            }
        };
        bc_seq = ca_bool.rest;
    }
    if bc_seq.first() == Some(&TAG_INTEGER) {
        bc_seq = expect_tag(bc_seq, TAG_INTEGER)?.rest;
    }
    if !bc_seq.is_empty() {
        return Err(invalid_cert("trailing fields in BasicConstraints"));
    }
    Ok(ca)
}

fn parse_validity(validity_seq: &[u8]) -> io::Result<CertValidity> {
    let start = read_tlv(validity_seq)?;
    let end = read_tlv(start.rest)?;
    if !end.rest.is_empty() {
        return Err(invalid_cert("trailing fields in Validity SEQUENCE"));
    }
    let not_before = parse_asn1_time(start.tag, start.value)?;
    let not_after = parse_asn1_time(end.tag, end.value)?;
    Ok(CertValidity {
        not_before,
        not_after,
    })
}

fn parse_digits(bytes: &[u8]) -> io::Result<u32> {
    let mut val = 0u32;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return Err(invalid_cert("non-digit in ASN.1 time"));
        }
        val = val * 10 + u32::from(b - b'0');
    }
    Ok(val)
}

fn parse_asn1_time(tag: u8, bytes: &[u8]) -> io::Result<SystemTime> {
    let (year, rest) = match tag {
        TAG_UTC_TIME => {
            if bytes.len() != 13 || bytes[12] != b'Z' {
                return Err(invalid_cert("malformed UTCTime"));
            }
            let yy = i64::from(parse_digits(&bytes[0..2])?);
            let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            (year, &bytes[2..12])
        }
        TAG_GENERALIZED_TIME => {
            if bytes.len() != 15 || bytes[14] != b'Z' {
                return Err(invalid_cert("malformed GeneralizedTime"));
            }
            let year = i64::from(parse_digits(&bytes[0..4])?);
            (year, &bytes[4..14])
        }
        _ => return Err(invalid_cert("expected UTCTime or GeneralizedTime")),
    };

    let month = parse_digits(&rest[0..2])?;
    let day = parse_digits(&rest[2..4])?;
    let hour = parse_digits(&rest[4..6])?;
    let minute = parse_digits(&rest[6..8])?;
    let second = parse_digits(&rest[8..10])?;

    if !(1..=12).contains(&month)
        || day == 0
        || day > days_in_month(year, month)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return Err(invalid_cert("out-of-range ASN.1 calendar timestamp"));
    }

    let days = days_from_civil(year, month, day);
    let secs = days
        .checked_mul(86_400)
        .and_then(|s| {
            s.checked_add(i64::from(hour) * 3600 + i64::from(minute) * 60 + i64::from(second))
        })
        .ok_or_else(|| invalid_cert("timestamp arithmetic overflow"))?;
    unix_secs_to_system_time(secs)
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Howard Hinnant's civil-to-days algorithm (days since `1970-01-01`).
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let era_year = y.rem_euclid(400).unsigned_abs();
    let m = u64::from(month);
    let d = u64::from(day);
    let year_day = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let era_day = era_year * 365 + era_year / 4 - era_year / 100 + year_day;
    era * 146_097 + i64::try_from(era_day).unwrap_or(0) - 719_468
}

/// Howard Hinnant's days-to-civil algorithm (days since `1970-01-01`).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let era_day = z.rem_euclid(146_097).unsigned_abs();
    let era_year = (era_day - era_day / 1460 + era_day / 36_524 - era_day / 146_096) / 365;
    let y = i64::try_from(era_year).unwrap_or(0) + era * 400;
    let year_day = era_day - (365 * era_year + era_year / 4 - era_year / 100);
    let mp = (5 * year_day + 2) / 153;
    let d = year_day - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    let month = u32::try_from(m).unwrap_or(1);
    let day = u32::try_from(d).unwrap_or(1);
    (year, month, day)
}

fn unix_secs_to_system_time(secs: i64) -> io::Result<SystemTime> {
    if secs >= 0 {
        UNIX_EPOCH
            .checked_add(Duration::from_secs(secs.unsigned_abs()))
            .ok_or_else(|| invalid_cert("timestamp exceeds SystemTime range"))
    } else {
        UNIX_EPOCH
            .checked_sub(Duration::from_secs(secs.unsigned_abs()))
            .ok_or_else(|| invalid_cert("timestamp precedes SystemTime range"))
    }
}

/// Format a Unix timestamp in seconds as UTC RFC 3339 (`YYYY-MM-DDTHH:MM:SSZ`).
pub(crate) fn format_unix_secs_rfc3339(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400).unsigned_abs();
    let hour = rem / 3600;
    let minute = (rem % 3600) / 60;
    let second = rem % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Format a [`SystemTime`] as UTC RFC 3339 (`YYYY-MM-DDTHH:MM:SSZ`).
pub(crate) fn format_system_time_rfc3339(ts: SystemTime) -> String {
    let secs = match ts.duration_since(UNIX_EPOCH) {
        Ok(d) => i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
        Err(e) => -i64::try_from(e.duration().as_secs()).unwrap_or(i64::MAX),
    };
    format_unix_secs_rfc3339(secs)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        if body.len() < 0x80 {
            out.push(u8::try_from(body.len()).unwrap());
        } else {
            let len_bytes = body.len().to_be_bytes();
            let first_nz = len_bytes.iter().position(|&b| b != 0).unwrap();
            let slice = &len_bytes[first_nz..];
            out.push(0x80 | u8::try_from(slice.len()).unwrap());
            out.extend_from_slice(slice);
        }
        out.extend_from_slice(body);
        out
    }

    fn wrap_cert(tbs_body: &[u8], extra_cert_field: &[u8]) -> Vec<u8> {
        let mut cert_body = Vec::new();
        cert_body.extend_from_slice(&tlv(TAG_SEQUENCE, tbs_body));
        cert_body.extend_from_slice(&tlv(TAG_SEQUENCE, &[])); // sig alg
        cert_body.extend_from_slice(&tlv(TAG_BIT_STRING, &[0x00])); // sig value
        cert_body.extend_from_slice(extra_cert_field);
        tlv(TAG_SEQUENCE, &cert_body)
    }

    fn minimal_tbs_fields(serial: &[u8], validity: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&tlv(TAG_INTEGER, serial));
        out.extend_from_slice(&tlv(TAG_SEQUENCE, &[])); // signature alg
        out.extend_from_slice(&tlv(TAG_SEQUENCE, &[])); // issuer
        out.extend_from_slice(&tlv(TAG_SEQUENCE, validity));
        out.extend_from_slice(&tlv(TAG_SEQUENCE, &[])); // subject
        out.extend_from_slice(&tlv(TAG_SEQUENCE, &[])); // spki
        out
    }

    fn valid_time_pair() -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&tlv(TAG_UTC_TIME, b"240101000000Z"));
        v.extend_from_slice(&tlv(TAG_UTC_TIME, b"250101000000Z"));
        v
    }

    #[test]
    fn x509_v1_and_synthetic_malformed_structures_handled_strictly() {
        // Valid X.509 v1 cert (no version tag, no extensions) -> is_ca=false.
        let v1_tbs = minimal_tbs_fields(&[0x01], &valid_time_pair());
        let info = parse_cert_info(&wrap_cert(&v1_tbs, &[])).unwrap();
        assert!(!info.is_ca);

        // Trailing field in outer Certificate SEQUENCE -> rejected.
        assert!(parse_cert_info(&wrap_cert(&v1_tbs, &[0x05, 0x00])).is_err());

        // Unsupported version (v4 = 3) -> rejected.
        let mut bad_ver = tlv(TAG_CTX_VERSION, &tlv(TAG_INTEGER, &[0x03]));
        bad_ver.extend_from_slice(&v1_tbs);
        assert!(parse_cert_info(&wrap_cert(&bad_ver, &[])).is_err());

        // Empty serialNumber -> rejected.
        let empty_serial = minimal_tbs_fields(&[], &valid_time_pair());
        assert!(parse_cert_info(&wrap_cert(&empty_serial, &[])).is_err());

        // Extensions present in v1 cert -> rejected.
        let mut v1_with_ext = v1_tbs.clone();
        v1_with_ext.extend_from_slice(&tlv(TAG_CTX_EXTENSIONS, &tlv(TAG_SEQUENCE, &[])));
        assert!(parse_cert_info(&wrap_cert(&v1_with_ext, &[])).is_err());

        // v3 cert with issuerUniqueID [1], subjectUniqueID [2], and trailing garbage -> rejected;
        // without trailing garbage -> accepted.
        let mut v3_uids = tlv(TAG_CTX_VERSION, &tlv(TAG_INTEGER, &[0x02]));
        v3_uids.extend_from_slice(&v1_tbs);
        v3_uids.extend_from_slice(&tlv(TAG_CTX_ISSUER_UID, &[0x00, 0x01]));
        v3_uids.extend_from_slice(&tlv(TAG_CTX_SUBJECT_UID, &[0x00, 0x02]));
        assert!(parse_cert_info(&wrap_cert(&v3_uids, &[])).is_ok());
        v3_uids.extend_from_slice(&[0x05, 0x00]);
        assert!(parse_cert_info(&wrap_cert(&v3_uids, &[])).is_err());
    }

    #[test]
    fn x509_extensions_basic_constraints_and_time_error_paths() {
        // Extensions wrapper trailing bytes, bad critical BOOLEAN, trailing ext field, duplicate BC.
        let mut bad_ext_wrap = tlv(TAG_SEQUENCE, &[]);
        bad_ext_wrap.extend_from_slice(&[0x05, 0x00]);
        assert!(parse_extensions(&bad_ext_wrap).is_err());

        let mut bad_crit = tlv(TAG_OID, OID_BASIC_CONSTRAINTS);
        bad_crit.extend_from_slice(&tlv(TAG_BOOLEAN, &[0x01])); // non-canonical DER bool
        bad_crit.extend_from_slice(&tlv(TAG_OCTET_STRING, &tlv(TAG_SEQUENCE, &[])));
        assert!(parse_extensions(&tlv(TAG_SEQUENCE, &tlv(TAG_SEQUENCE, &bad_crit))).is_err());

        let mut trail_ext = tlv(TAG_OID, OID_BASIC_CONSTRAINTS);
        trail_ext.extend_from_slice(&tlv(TAG_OCTET_STRING, &tlv(TAG_SEQUENCE, &[])));
        trail_ext.extend_from_slice(&[0x05, 0x00]);
        assert!(parse_extensions(&tlv(TAG_SEQUENCE, &tlv(TAG_SEQUENCE, &trail_ext))).is_err());

        let mut one_bc = tlv(TAG_OID, OID_BASIC_CONSTRAINTS);
        one_bc.extend_from_slice(&tlv(
            TAG_OCTET_STRING,
            &tlv(TAG_SEQUENCE, &tlv(TAG_BOOLEAN, &[0x00])),
        ));
        let bc_ext = tlv(TAG_SEQUENCE, &one_bc);
        assert!(!parse_extensions(&tlv(TAG_SEQUENCE, &bc_ext)).unwrap().0);
        let mut dup_bc = bc_ext.clone();
        dup_bc.extend_from_slice(&bc_ext);
        assert!(parse_extensions(&tlv(TAG_SEQUENCE, &dup_bc)).is_err());

        // BasicConstraints edge cases: trailing bytes, bad bool len, non-canonical bool, trailing fields.
        let mut bc_trail = tlv(TAG_SEQUENCE, &[]);
        bc_trail.push(0x00);
        assert!(parse_basic_constraints_ca(&bc_trail).is_err());
        assert!(parse_basic_constraints_ca(&tlv(TAG_SEQUENCE, &tlv(TAG_BOOLEAN, &[]))).is_err());
        assert!(
            parse_basic_constraints_ca(&tlv(TAG_SEQUENCE, &tlv(TAG_BOOLEAN, &[0x42]))).is_err()
        );
        let mut bc_extra = tlv(TAG_BOOLEAN, &[0xff]);
        bc_extra.extend_from_slice(&tlv(TAG_INTEGER, &[0x00]));
        bc_extra.extend_from_slice(&[0x05, 0x00]);
        assert!(parse_basic_constraints_ca(&tlv(TAG_SEQUENCE, &bc_extra)).is_err());

        // Validity and ASN.1 time error paths.
        let mut v_trail = valid_time_pair();
        v_trail.extend_from_slice(&[0x05, 0x00]);
        assert!(parse_validity(&v_trail).is_err());
        assert!(parse_asn1_time(TAG_UTC_TIME, b"240101000000X").is_err());
        assert!(parse_asn1_time(TAG_GENERALIZED_TIME, b"20240101000000X").is_err());
        assert!(parse_asn1_time(TAG_INTEGER, b"240101000000Z").is_err());
        assert!(parse_asn1_time(TAG_UTC_TIME, b"24a101000000Z").is_err());
        assert!(parse_asn1_time(TAG_UTC_TIME, b"241301000000Z").is_err());
        assert!(parse_asn1_time(TAG_UTC_TIME, b"230229000000Z").is_err());
        assert_eq!(days_in_month(2024, 13), 0);
    }
}
