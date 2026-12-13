//! Minimal, strict ASN.1 DER X.509 certificate metadata parser.
//!
//! Extracts validity (`notBefore`/`notAfter`), serial number, self-issued/DN
//! shape, and `BasicConstraints` `cA` status in pure safe Rust with no extra
//! external dependencies.

use std::fmt::Write as _;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const TAG_BOOLEAN: u8 = 0x01;
const TAG_INTEGER: u8 = 0x02;
const TAG_BIT_STRING: u8 = 0x03;
const TAG_OCTET_STRING: u8 = 0x04;
const TAG_OID: u8 = 0x06;
const TAG_UTF8_STRING: u8 = 0x0C;
const TAG_NUMERIC_STRING: u8 = 0x12;
const TAG_PRINTABLE_STRING: u8 = 0x13;
const TAG_TELETEX_STRING: u8 = 0x14;
const TAG_IA5_STRING: u8 = 0x16;
const TAG_UTC_TIME: u8 = 0x17;
const TAG_GENERALIZED_TIME: u8 = 0x18;
const TAG_VISIBLE_STRING: u8 = 0x1A;
const TAG_BMP_STRING: u8 = 0x1E;
const TAG_SEQUENCE: u8 = 0x30;
const TAG_SET: u8 = 0x31;
const TAG_CTX_VERSION: u8 = 0xA0;
const TAG_CTX_ISSUER_UID: u8 = 0x81;
const TAG_CTX_SUBJECT_UID: u8 = 0x82;
const TAG_CTX_EXTENSIONS: u8 = 0xA3;

const SAN_TAG_EMAIL: u8 = 0x81;
const SAN_TAG_DNS: u8 = 0x82;
const SAN_TAG_URI: u8 = 0x86;
const SAN_TAG_IP: u8 = 0x87;

/// OID `2.5.4.3` (`id-at-commonName`).
const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
/// OID `2.5.4.6` (`id-at-countryName`).
const OID_COUNTRY: &[u8] = &[0x55, 0x04, 0x06];
/// OID `2.5.4.7` (`id-at-localityName`).
const OID_LOCALITY: &[u8] = &[0x55, 0x04, 0x07];
/// OID `2.5.4.8` (`id-at-stateOrProvinceName`).
const OID_STATE: &[u8] = &[0x55, 0x04, 0x08];
/// OID `2.5.4.10` (`id-at-organizationName`).
const OID_ORGANIZATION: &[u8] = &[0x55, 0x04, 0x0A];
/// OID `2.5.4.11` (`id-at-organizationalUnitName`).
const OID_ORG_UNIT: &[u8] = &[0x55, 0x04, 0x0B];
/// OID `1.2.840.113549.1.9.1` (`pkcs-9-at-emailAddress`).
const OID_EMAIL_ADDRESS: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x01];
/// OID `0.9.2342.19200300.100.1.1` (`userid`).
const OID_UID: &[u8] = &[0x09, 0x92, 0x26, 0x89, 0x93, 0xF2, 0x2C, 0x64, 0x01, 0x01];
/// OID `2.5.29.14` (`id-ce-subjectKeyIdentifier`).
const OID_SUBJECT_KEY_ID: &[u8] = &[0x55, 0x1d, 0x0e];
/// OID `2.5.29.17` (`id-ce-subjectAltName`).
const OID_SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1d, 0x11];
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

/// Extracted identity metadata from a verified X.509 client certificate leaf.
///
/// Intended for populating connection context and audit logs after a
/// successful mTLS handshake (`tls_stream.get_ref().1.peer_certificates()`).
/// All string fields are sanitized against ASCII/Unicode control characters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientCertIdentity {
    /// Subject Common Name (`CN`, OID `2.5.4.3`), if present.
    pub subject_cn: Option<String>,
    /// Formatted subject distinguished name (e.g. `CN=alice, O=Acme`).
    pub subject_dn: String,
    /// Subject Alternative Name (`SAN`, OID `2.5.29.17`) entries formatted as
    /// `DNS:...`, `email:...`, `URI:...`, or `IP:...`.
    pub subject_alt_names: Vec<String>,
    /// Lowercase hex-encoded SHA-256 fingerprint of the leaf certificate DER.
    pub sha256_fingerprint: String,
    /// Lowercase hex-encoded certificate serial number.
    pub serial_hex: String,
    /// Certificate validity window (`notBefore` ..= `notAfter`).
    pub validity: CertValidity,
}

/// Parsed security-relevant fields from a DER-encoded X.509 certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub(crate) struct ParsedCertInfo {
    pub(crate) validity: CertValidity,
    pub(crate) serial_der: Vec<u8>,
    pub(crate) is_self_issued: bool,
    pub(crate) is_ca: bool,
    pub(crate) has_basic_constraints: bool,
    pub(crate) has_subject_key_id: bool,
    pub(crate) cups_self_signed_profile: bool,
    pub(crate) subject_cn: Option<String>,
    pub(crate) subject_dn: String,
    pub(crate) subject_alt_names: Vec<String>,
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
    let parsed_subject = parse_subject_dn(subject.value)?;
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
    let ext_info = if tbs_rest.first() == Some(&TAG_CTX_EXTENSIONS) {
        if version < 2 {
            return Err(invalid_cert("extensions present in non-v3 certificate"));
        }
        let ext_wrap = expect_tag(tbs_rest, TAG_CTX_EXTENSIONS)?;
        tbs_rest = ext_wrap.rest;
        parse_extensions(ext_wrap.value)?
    } else {
        ParsedExtensions::default()
    };

    if !tbs_rest.is_empty() {
        return Err(invalid_cert("trailing fields in TBSCertificate"));
    }

    let is_self_issued = issuer.full == subject.full;
    let cups_self_signed_profile = is_self_issued
        && !ext_info.is_ca
        && parsed_subject.has_only_common_name
        && !ext_info.has_authority_key_id;

    Ok(ParsedCertInfo {
        validity,
        serial_der: serial.value.to_vec(),
        is_self_issued,
        is_ca: ext_info.is_ca,
        has_basic_constraints: ext_info.has_basic_constraints,
        has_subject_key_id: ext_info.has_subject_key_id,
        cups_self_signed_profile,
        subject_cn: parsed_subject.common_name,
        subject_dn: parsed_subject.formatted_dn,
        subject_alt_names: ext_info.subject_alt_names,
    })
}

/// Extract [`ClientCertIdentity`] (subject CN/DN, SANs, SHA-256 fingerprint,
/// serial, validity) from a DER-encoded X.509 certificate.
pub(crate) fn parse_client_cert_identity(der: &[u8]) -> io::Result<ClientCertIdentity> {
    let info = parse_cert_info(der)?;
    let digest = sha256(der);
    Ok(ClientCertIdentity {
        subject_cn: info.subject_cn,
        subject_dn: info.subject_dn,
        subject_alt_names: info.subject_alt_names,
        sha256_fingerprint: hex_lower(&digest),
        serial_hex: hex_lower(&info.serial_der),
        validity: info.validity,
    })
}

/// Validate the outer ASN.1 DER structure of an X.509 CRL
/// (`CertificateList ::= SEQUENCE { tbsCertList SEQUENCE, signatureAlgorithm SEQUENCE, signatureValue BIT STRING }`).
pub(crate) fn validate_crl_der(der: &[u8]) -> io::Result<()> {
    let list_tlv = expect_tag(der, TAG_SEQUENCE)?;
    if !list_tlv.rest.is_empty() {
        return Err(invalid_cert(
            "trailing bytes after CertificateList SEQUENCE",
        ));
    }
    let tbs = expect_tag(list_tlv.value, TAG_SEQUENCE)?;
    let sig_alg = expect_tag(tbs.rest, TAG_SEQUENCE)?;
    let sig_val = expect_tag(sig_alg.rest, TAG_BIT_STRING)?;
    if !sig_val.rest.is_empty() {
        return Err(invalid_cert("trailing fields in CertificateList SEQUENCE"));
    }
    Ok(())
}

struct ParsedSubjectDn {
    has_only_common_name: bool,
    common_name: Option<String>,
    formatted_dn: String,
}

fn sanitize_cert_text(raw: &str) -> String {
    raw.chars().filter(|c| !c.is_control()).collect()
}

fn escape_dn_value(raw: &str) -> String {
    let clean = sanitize_cert_text(raw);
    let mut out = String::with_capacity(clean.len());
    for ch in clean.chars() {
        if matches!(ch, ',' | '=' | '\\' | '+' | '"' | '<' | '>' | ';') {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

fn decode_asn1_string(tlv: &Tlv<'_>) -> Option<String> {
    match tlv.tag {
        TAG_UTF8_STRING | TAG_PRINTABLE_STRING | TAG_IA5_STRING | TAG_NUMERIC_STRING
        | TAG_VISIBLE_STRING => std::str::from_utf8(tlv.value).ok().map(ToString::to_string),
        TAG_TELETEX_STRING => Some(tlv.value.iter().map(|&b| char::from(b)).collect()),
        TAG_BMP_STRING => {
            if !tlv.value.len().is_multiple_of(2) {
                return None;
            }
            let (pairs, _) = tlv.value.as_chunks::<2>();
            let units = pairs.iter().map(|c| u16::from_be_bytes(*c));
            char::decode_utf16(units)
                .collect::<Result<String, _>>()
                .ok()
        }
        _ => None,
    }
}

fn oid_attr_name(oid: &[u8]) -> Option<&'static str> {
    match oid {
        OID_COMMON_NAME => Some("CN"),
        OID_ORGANIZATION => Some("O"),
        OID_ORG_UNIT => Some("OU"),
        OID_COUNTRY => Some("C"),
        OID_LOCALITY => Some("L"),
        OID_STATE => Some("ST"),
        OID_EMAIL_ADDRESS => Some("emailAddress"),
        OID_UID => Some("UID"),
        _ => None,
    }
}

fn parse_subject_dn(mut subject_body: &[u8]) -> io::Result<ParsedSubjectDn> {
    let mut saw_any = false;
    let mut all_cn = true;
    let mut common_name: Option<String> = None;
    let mut dn_parts: Vec<String> = Vec::new();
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
            if !oid.rest.is_empty() {
                let val_tlv = read_tlv(oid.rest)?;
                if let Some(raw_val) = decode_asn1_string(&val_tlv) {
                    if oid.value == OID_COMMON_NAME && common_name.is_none() {
                        common_name = Some(sanitize_cert_text(&raw_val));
                    }
                    if let Some(label) = oid_attr_name(oid.value) {
                        dn_parts.push(format!("{label}={}", escape_dn_value(&raw_val)));
                    }
                }
            }
        }
    }
    Ok(ParsedSubjectDn {
        has_only_common_name: saw_any && all_cn,
        common_name,
        formatted_dn: dn_parts.join(", "),
    })
}

#[derive(Default)]
#[allow(clippy::struct_excessive_bools)]
struct ParsedExtensions {
    is_ca: bool,
    has_basic_constraints: bool,
    has_authority_key_id: bool,
    has_subject_key_id: bool,
    subject_alt_names: Vec<String>,
}

fn parse_extensions(ext_wrap: &[u8]) -> io::Result<ParsedExtensions> {
    let ext_list = expect_tag(ext_wrap, TAG_SEQUENCE)?;
    if !ext_list.rest.is_empty() {
        return Err(invalid_cert("trailing bytes in extensions wrapper"));
    }

    let mut exts = ext_list.value;
    let mut out = ParsedExtensions::default();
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
            if out.has_basic_constraints {
                return Err(invalid_cert("duplicate BasicConstraints extension"));
            }
            out.has_basic_constraints = true;
            out.is_ca = parse_basic_constraints_ca(ext_val.value)?;
        } else if oid.value == OID_AUTHORITY_KEY_ID {
            out.has_authority_key_id = true;
        } else if oid.value == OID_SUBJECT_KEY_ID {
            out.has_subject_key_id = true;
        } else if oid.value == OID_SUBJECT_ALT_NAME {
            out.subject_alt_names
                .extend(parse_subject_alt_names(ext_val.value)?);
        }
    }
    Ok(out)
}

fn parse_subject_alt_names(ext_value: &[u8]) -> io::Result<Vec<String>> {
    let seq = expect_tag(ext_value, TAG_SEQUENCE)?;
    if !seq.rest.is_empty() {
        return Err(invalid_cert("trailing bytes after SubjectAltName SEQUENCE"));
    }
    let mut rest = seq.value;
    let mut names = Vec::new();
    while !rest.is_empty() {
        let item = read_tlv(rest)?;
        rest = item.rest;
        match item.tag {
            SAN_TAG_EMAIL => {
                if let Ok(s) = std::str::from_utf8(item.value) {
                    names.push(format!("email:{}", sanitize_cert_text(s)));
                }
            }
            SAN_TAG_DNS => {
                if let Ok(s) = std::str::from_utf8(item.value) {
                    names.push(format!("DNS:{}", sanitize_cert_text(s)));
                }
            }
            SAN_TAG_URI => {
                if let Ok(s) = std::str::from_utf8(item.value) {
                    names.push(format!("URI:{}", sanitize_cert_text(s)));
                }
            }
            SAN_TAG_IP => match item.value.len() {
                4 => {
                    let ip =
                        Ipv4Addr::new(item.value[0], item.value[1], item.value[2], item.value[3]);
                    names.push(format!("IP:{ip}"));
                }
                16 => {
                    let mut octets = [0u8; 16];
                    octets.copy_from_slice(item.value);
                    let ip = Ipv6Addr::from(octets);
                    names.push(format!("IP:{ip}"));
                }
                _ => {
                    return Err(invalid_cert("invalid IP address length in SubjectAltName"));
                }
            },
            _ => {}
        }
    }
    Ok(names)
}

pub(crate) fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Pure safe Rust FIPS 180-4 SHA-256 digest (used for certificate fingerprints).
#[allow(clippy::unreadable_literal, clippy::many_single_char_names)]
pub(crate) fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    let mut state: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let compress = |state: &mut [u32; 8], block: &[u8; 64]| {
        let mut w = [0u32; 64];
        let (words, _) = block.as_chunks::<4>();
        for (dst, src) in w[..16].iter_mut().zip(words) {
            *dst = u32::from_be_bytes(*src);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        let delta = [a, b, c, d, e, f, g, h];
        for (dst, add) in state.iter_mut().zip(delta) {
            *dst = dst.wrapping_add(add);
        }
    };

    let (blocks, rem) = data.as_chunks::<64>();
    for block in blocks {
        compress(&mut state, block);
    }

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut tail = [0u8; 64];
    tail[..rem.len()].copy_from_slice(rem);
    tail[rem.len()] = 0x80;
    if rem.len() >= 56 {
        compress(&mut state, &tail);
        tail = [0u8; 64];
    }
    tail[56..64].copy_from_slice(&bit_len.to_be_bytes());
    compress(&mut state, &tail);

    let mut digest = [0u8; 32];
    for (i, word) in state.iter().enumerate() {
        digest[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
    }
    digest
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
        assert!(!parse_extensions(&tlv(TAG_SEQUENCE, &bc_ext)).unwrap().is_ca);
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

    #[test]
    fn sha256_matches_nist_vectors_and_san_ip_validation() {
        assert_eq!(
            hex_lower(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex_lower(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex_lower(&sha256(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        // 56-byte boundary (forces second compression block for padding)
        assert_eq!(
            hex_lower(&sha256(&[b'a'; 56])),
            "b35439a4ac6f0948b6d6f9e3c6af0f5f590ce20f1bde7090ef7970686ec6738a"
        );

        // Invalid SAN IP length (3 bytes) fails closed.
        let bad_san = tlv(TAG_SEQUENCE, &tlv(SAN_TAG_IP, &[127, 0, 1]));
        assert!(parse_subject_alt_names(&bad_san).is_err());
    }

    #[test]
    fn coverage_crl_dn_string_types_oids_and_san_variants() {
        // validate_crl_der trailing bytes outside and inside CertificateList SEQUENCE.
        let mut crl_body = Vec::new();
        crl_body.extend_from_slice(&tlv(TAG_SEQUENCE, &[]));
        crl_body.extend_from_slice(&tlv(TAG_SEQUENCE, &[]));
        crl_body.extend_from_slice(&tlv(TAG_BIT_STRING, &[0x00]));
        let mut crl_outer_trail = tlv(TAG_SEQUENCE, &crl_body);
        crl_outer_trail.push(0x00);
        assert!(validate_crl_der(&crl_outer_trail).is_err());

        let mut crl_inner_trail = crl_body.clone();
        crl_inner_trail.extend_from_slice(&[0x05, 0x00]);
        assert!(validate_crl_der(&tlv(TAG_SEQUENCE, &crl_inner_trail)).is_err());

        // decode_asn1_string: TeletexString, BMPString (valid UTF-16BE + odd length), unknown tag.
        let t61 = tlv(TAG_TELETEX_STRING, b"Teletex");
        assert_eq!(
            decode_asn1_string(&read_tlv(&t61).unwrap()).as_deref(),
            Some("Teletex")
        );
        let bmp_ok = tlv(TAG_BMP_STRING, &[0x00, b'H', 0x00, b'i']);
        assert_eq!(
            decode_asn1_string(&read_tlv(&bmp_ok).unwrap()).as_deref(),
            Some("Hi")
        );
        let bmp_odd = tlv(TAG_BMP_STRING, &[0x00, b'H', 0x00]);
        assert_eq!(decode_asn1_string(&read_tlv(&bmp_odd).unwrap()), None);
        let non_str = tlv(TAG_INTEGER, &[0x01]);
        assert_eq!(decode_asn1_string(&read_tlv(&non_str).unwrap()), None);

        // parse_subject_dn with all known OIDs, escaped DN chars, unknown OID, and >=128 byte TLV.
        let mut dn_body = Vec::new();
        let attrs: &[(&[u8], u8, &[u8])] = &[
            (OID_COMMON_NAME, TAG_UTF8_STRING, b"a,b=c\\d+e\"f<g>h;i"),
            (OID_ORG_UNIT, TAG_UTF8_STRING, b"Engineering"),
            (OID_COUNTRY, TAG_PRINTABLE_STRING, b"US"),
            (OID_LOCALITY, TAG_UTF8_STRING, b"Seattle"),
            (OID_STATE, TAG_UTF8_STRING, b"WA"),
            (OID_EMAIL_ADDRESS, TAG_IA5_STRING, b"ops@example.com"),
            (OID_UID, TAG_UTF8_STRING, b"cups-svc"),
            (&[0x2a, 0x03, 0x04], TAG_UTF8_STRING, b"ignored-oid"),
            (OID_ORGANIZATION, TAG_INTEGER, &[0x01]),
        ];
        for &(oid, tag, val) in attrs {
            let mut atv = tlv(TAG_OID, oid);
            atv.extend_from_slice(&tlv(tag, val));
            dn_body.extend_from_slice(&tlv(TAG_SET, &tlv(TAG_SEQUENCE, &atv)));
        }
        // Long TLV body (>= 128 bytes) exercises multi-byte length encoding in helper `tlv`.
        let wrapped_dn = tlv(TAG_SEQUENCE, &dn_body);
        assert!(dn_body.len() >= 128);
        let parsed = parse_subject_dn(read_tlv(&wrapped_dn).unwrap().value).unwrap();
        assert!(!parsed.has_only_common_name);
        assert!(parsed.formatted_dn.contains("OU=Engineering"));
        assert!(parsed.formatted_dn.contains("C=US"));
        assert!(parsed.formatted_dn.contains("L=Seattle"));
        assert!(parsed.formatted_dn.contains("ST=WA"));
        assert!(parsed.formatted_dn.contains("emailAddress=ops@example.com"));
        assert!(parsed.formatted_dn.contains("UID=cups-svc"));
        assert!(parsed.formatted_dn.contains(r"CN=a\,b\=c\\d\+e"));

        // parse_subject_alt_names: URI, unknown tag skipped, and trailing bytes after SEQUENCE rejected.
        let mut san_items = Vec::new();
        san_items.extend_from_slice(&tlv(SAN_TAG_URI, b"https://printer.local/ipp"));
        san_items.extend_from_slice(&tlv(0x80, b"other-name"));
        let san_seq = tlv(TAG_SEQUENCE, &san_items);
        let parsed_sans = parse_subject_alt_names(&san_seq).unwrap();
        assert_eq!(parsed_sans, vec!["URI:https://printer.local/ipp"]);
        let mut san_trail = san_seq;
        san_trail.push(0x00);
        assert!(parse_subject_alt_names(&san_trail).is_err());
    }
}
