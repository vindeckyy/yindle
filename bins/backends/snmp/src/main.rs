//! `snmp` backend — SNMP network-printer discovery (`backend/snmp.c`).
//!
//! Reads `snmp.conf` (`Address`, `Community`, `DebugLevel`, `MaxRunTime`),
//! sends properly BER-encoded `SNMPv1` `GetRequest` probes for `sysDescr.0`
//! and IEEE-1284 printer MIB OIDs, strictly decodes ASN.1 BER `GetResponse`
//! varbinds (never confusing the community string with `sysDescr`), validates
//! responder IPs against SSRF policy, probes candidate printer ports (`9100`,
//! `631`, `515`), and emits sanitized printable `socket://`/`ipp://`/`lpd://`
//! discovery lines.

use backend_common::{self as bc, SsrfPolicy};
use std::collections::{HashMap, HashSet};
use std::env;
use std::io::Write;
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const OID_SYS_DESCR: &[u32] = &[1, 3, 6, 1, 2, 1, 1, 1, 0];
const OID_HR_DEVICE_DESCR: &[u32] = &[1, 3, 6, 1, 2, 1, 25, 3, 2, 1, 3, 1];
const OID_PWG_DEVICE_ID: &[u32] = &[1, 3, 6, 1, 4, 1, 2699, 1, 2, 1, 2, 1, 1, 3, 1];
const OID_HP_DEVICE_ID: &[u32] = &[1, 3, 6, 1, 4, 1, 11, 2, 3, 9, 1, 1, 7, 0];
const MAX_BER_DEPTH: usize = 16;

const DEFAULT_PROBE_PORTS: &[(u16, &str)] = &[(9100, "socket"), (631, "ipp"), (515, "lpd")];

/// Parsed `snmp.conf` settings.
#[derive(Debug, Clone, PartialEq, Eq)]
struct SnmpConfig {
    addresses: Vec<String>,
    communities: Vec<String>,
    debug_level: u32,
    max_run_time: Duration,
}

impl Default for SnmpConfig {
    fn default() -> Self {
        Self {
            addresses: vec!["255.255.255.255".to_string()],
            communities: vec!["public".to_string()],
            debug_level: 0,
            max_run_time: Duration::from_secs(3),
        }
    }
}

/// Parse CUPS `snmp.conf` directives (`Address`, `Community`, `DebugLevel`, `MaxRunTime`).
fn parse_snmp_conf(text: &str) -> SnmpConfig {
    let mut addresses = Vec::new();
    let mut communities = Vec::new();
    let mut debug_level = 0u32;
    let mut max_run_time = Duration::from_secs(3);

    for raw in text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(key) = parts.next() else {
            continue;
        };
        let Some(val) = parts.next() else {
            continue;
        };
        if key.eq_ignore_ascii_case("Address") {
            let addr = if val.eq_ignore_ascii_case("@LOCAL")
                || val.to_ascii_uppercase().starts_with("@IF(")
            {
                "255.255.255.255".to_string()
            } else {
                val.to_string()
            };
            if !addresses.contains(&addr) {
                addresses.push(addr);
            }
        } else if key.eq_ignore_ascii_case("Community") {
            let comm = val.to_string();
            if !comm.is_empty() && !communities.contains(&comm) {
                communities.push(comm);
            }
        } else if key.eq_ignore_ascii_case("DebugLevel") {
            if let Ok(lvl) = val.parse::<u32>() {
                debug_level = lvl;
            }
        } else if key.eq_ignore_ascii_case("MaxRunTime") {
            if let Ok(secs) = val.parse::<u64>() {
                max_run_time = Duration::from_secs(secs.clamp(1, 300));
            }
        }
    }

    if addresses.is_empty() {
        addresses.push("255.255.255.255".to_string());
    }
    if communities.is_empty() {
        communities.push("public".to_string());
    }
    SnmpConfig {
        addresses,
        communities,
        debug_level,
        max_run_time,
    }
}

fn load_snmp_conf(override_path: Option<&Path>, server_root: Option<&Path>) -> SnmpConfig {
    let path = override_path.map_or_else(
        || {
            server_root
                .unwrap_or_else(|| Path::new("/etc/cups"))
                .join("snmp.conf")
        },
        Path::to_path_buf,
    );
    std::fs::read_to_string(path).map_or_else(|_| SnmpConfig::default(), |t| parse_snmp_conf(&t))
}

// ---------- ASN.1 BER codec ----------

fn encode_ber_len(len: usize, out: &mut Vec<u8>) {
    if len < 0x80 {
        out.push(u8::try_from(len).unwrap_or(0));
    } else {
        let bytes = len.to_be_bytes();
        let first_nz = bytes
            .iter()
            .position(|&b| b != 0)
            .unwrap_or(bytes.len() - 1);
        let slice = &bytes[first_nz..];
        out.push(0x80 | u8::try_from(slice.len()).unwrap_or(1));
        out.extend_from_slice(slice);
    }
}

fn encode_tlv(tag: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + payload.len());
    out.push(tag);
    encode_ber_len(payload.len(), &mut out);
    out.extend_from_slice(payload);
    out
}

fn encode_int(val: i32) -> Vec<u8> {
    let bytes = val.to_be_bytes();
    let mut start = 0;
    while start < 3 {
        let b0 = bytes[start];
        let b1 = bytes[start + 1];
        if (b0 == 0x00 && (b1 & 0x80) == 0) || (b0 == 0xff && (b1 & 0x80) != 0) {
            start += 1;
        } else {
            break;
        }
    }
    encode_tlv(0x02, &bytes[start..])
}

fn push_vlq_u32(val: u32, payload: &mut Vec<u8>) {
    let mut tmp = [0u8; 5];
    let mut n = 0usize;
    let mut v = val;
    tmp[n] = (v & 0x7f) as u8;
    n += 1;
    v >>= 7;
    while v > 0 {
        tmp[n] = ((v & 0x7f) as u8) | 0x80;
        n += 1;
        v >>= 7;
    }
    for i in (0..n).rev() {
        payload.push(tmp[i]);
    }
}

fn encode_oid(arcs: &[u32]) -> Vec<u8> {
    let mut payload = Vec::new();
    if arcs.len() >= 2 {
        let first_sub = arcs[0].saturating_mul(40).saturating_add(arcs[1]);
        push_vlq_u32(first_sub, &mut payload);
        for &arc in &arcs[2..] {
            push_vlq_u32(arc, &mut payload);
        }
    }
    encode_tlv(0x06, &payload)
}

/// Build an `SNMPv1` `GetRequest` packet for the requested OIDs.
fn build_get_request(community: &[u8], req_id: i32, oids: &[&[u32]]) -> Vec<u8> {
    let mut varlist_body = Vec::new();
    for oid in oids {
        let mut vb = encode_oid(oid);
        vb.extend_from_slice(&[0x05, 0x00]); // NULL
        varlist_body.extend_from_slice(&encode_tlv(0x30, &vb));
    }
    let varlist = encode_tlv(0x30, &varlist_body);

    let mut pdu_body = Vec::new();
    pdu_body.extend_from_slice(&encode_int(req_id));
    pdu_body.extend_from_slice(&encode_int(0)); // error-status
    pdu_body.extend_from_slice(&encode_int(0)); // error-index
    pdu_body.extend_from_slice(&varlist);
    let pdu = encode_tlv(0xa0, &pdu_body);

    let mut msg_body = Vec::new();
    msg_body.extend_from_slice(&encode_int(0)); // version = v1
    msg_body.extend_from_slice(&encode_tlv(0x04, community));
    msg_body.extend_from_slice(&pdu);
    encode_tlv(0x30, &msg_body)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum BerValue {
    Integer(i64),
    OctetString(Vec<u8>),
    Null,
    ObjectIdentifier(Vec<u32>),
    Sequence(Vec<BerValue>),
    Context(u8, Vec<BerValue>),
    Other(u8, Vec<u8>),
}

fn decode_ber_len(input: &[u8]) -> Option<(usize, &[u8])> {
    let (&first, rest) = input.split_first()?;
    if first < 0x80 {
        return Some((usize::from(first), rest));
    }
    let count = usize::from(first & 0x7f);
    if count == 0 || count > 4 || rest.len() < count {
        return None;
    }
    let mut len = 0usize;
    for &b in &rest[..count] {
        len = (len << 8) | usize::from(b);
    }
    Some((len, &rest[count..]))
}

fn decode_oid(bytes: &[u8]) -> Option<Vec<u32>> {
    if bytes.is_empty() {
        return None;
    }
    // Decode every base-128 VLQ subidentifier (including the first combined
    // subidentifier `40 * X + Y`, which spans multiple bytes for `2.x` with `x >= 48`).
    let mut subs = Vec::with_capacity(bytes.len());
    let mut cur = 0u32;
    let mut in_arc = false;
    for &b in bytes {
        if !in_arc && b == 0x80 {
            // Non-minimal leading 0x80 violates X.690 §8.19.2.
            return None;
        }
        cur = cur.checked_shl(7)?.checked_add(u32::from(b & 0x7f))?;
        in_arc = true;
        if b & 0x80 == 0 {
            subs.push(cur);
            cur = 0;
            in_arc = false;
        }
    }
    if in_arc || subs.is_empty() {
        return None;
    }
    let first_sub = subs[0];
    let mut arcs = Vec::with_capacity(subs.len() + 1);
    if first_sub < 40 {
        arcs.push(0);
        arcs.push(first_sub);
    } else if first_sub < 80 {
        arcs.push(1);
        arcs.push(first_sub - 40);
    } else {
        arcs.push(2);
        arcs.push(first_sub - 80);
    }
    arcs.extend_from_slice(&subs[1..]);
    Some(arcs)
}

fn decode_int(bytes: &[u8]) -> Option<i64> {
    if bytes.is_empty() || bytes.len() > 8 {
        return None;
    }
    let mut val: i64 = if bytes[0] & 0x80 != 0 { -1 } else { 0 };
    for &b in bytes {
        val = (val << 8) | i64::from(b);
    }
    Some(val)
}

fn decode_ber_seq(mut slice: &[u8], depth: usize) -> Option<Vec<BerValue>> {
    let mut items = Vec::new();
    while !slice.is_empty() {
        let (item, rem) = decode_ber(slice, depth + 1)?;
        items.push(item);
        slice = rem;
    }
    Some(items)
}

fn decode_ber(input: &[u8], depth: usize) -> Option<(BerValue, &[u8])> {
    if depth > MAX_BER_DEPTH {
        return None;
    }
    let (&tag, after_tag) = input.split_first()?;
    let (len, after_len) = decode_ber_len(after_tag)?;
    if after_len.len() < len {
        return None;
    }
    let (payload, rem) = after_len.split_at(len);
    let val = match tag {
        0x02 => BerValue::Integer(decode_int(payload)?),
        0x04 => BerValue::OctetString(payload.to_vec()),
        0x05 => {
            if !payload.is_empty() {
                return None;
            }
            BerValue::Null
        }
        0x06 => BerValue::ObjectIdentifier(decode_oid(payload)?),
        0x30 => BerValue::Sequence(decode_ber_seq(payload, depth)?),
        // Constructed context-specific tags (e.g. GetResponse-PDU = 0xa2).
        t if (t & 0xe0) == 0xa0 => BerValue::Context(t, decode_ber_seq(payload, depth)?),
        other => BerValue::Other(other, payload.to_vec()),
    };
    Some((val, rem))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SnmpResponse {
    community: String,
    request_id: i64,
    error_status: i64,
    varbinds: Vec<(Vec<u32>, BerValue)>,
}

/// Strictly parse an SNMPv1/v2c `GetResponse-PDU` packet (including non-zero
/// `error_status` responses so callers can distinguish `noSuchName` from stray packets).
fn parse_snmp_response_any_status(
    pkt: &[u8],
    expected_req_id: Option<i32>,
) -> Option<SnmpResponse> {
    let (BerValue::Sequence(top), _) = decode_ber(pkt, 0)? else {
        return None;
    };
    if top.len() < 3 {
        return None;
    }
    let BerValue::Integer(version) = top[0] else {
        return None;
    };
    if version != 0 && version != 1 {
        return None;
    }
    let BerValue::OctetString(comm_bytes) = &top[1] else {
        return None;
    };
    let BerValue::Context(0xa2, pdu_items) = &top[2] else {
        return None;
    };
    if pdu_items.len() < 4 {
        return None;
    }
    let BerValue::Integer(request_id) = pdu_items[0] else {
        return None;
    };
    if let Some(want) = expected_req_id {
        if request_id != i64::from(want) {
            return None;
        }
    }
    let BerValue::Integer(error_status) = pdu_items[1] else {
        return None;
    };
    let BerValue::Sequence(raw_vbs) = &pdu_items[3] else {
        return None;
    };

    let mut varbinds = Vec::new();
    for vb in raw_vbs {
        if let BerValue::Sequence(pair) = vb {
            if pair.len() == 2 {
                if let BerValue::ObjectIdentifier(oid) = &pair[0] {
                    varbinds.push((oid.clone(), pair[1].clone()));
                }
            }
        }
    }
    Some(SnmpResponse {
        community: String::from_utf8_lossy(comm_bytes).into_owned(),
        request_id,
        error_status,
        varbinds,
    })
}

/// Strictly parse an SNMPv1/v2c `GetResponse-PDU` packet requiring `error_status == 0`.
fn parse_snmp_response(pkt: &[u8], expected_req_id: Option<i32>) -> Option<SnmpResponse> {
    let resp = parse_snmp_response_any_status(pkt, expected_req_id)?;
    (resp.error_status == 0).then_some(resp)
}

/// Extract sanitized `(make_model, device_id)` from decoded SNMP varbinds.
fn extract_printer_info(resp: &SnmpResponse) -> (String, String) {
    let mut sys_descr = String::new();
    let mut hr_descr = String::new();
    let mut device_id = String::new();

    for (oid, val) in &resp.varbinds {
        let BerValue::OctetString(bytes) = val else {
            continue;
        };
        let clean = bc::sanitize_field(&String::from_utf8_lossy(bytes));
        if clean.is_empty() {
            continue;
        }
        if oid.as_slice() == OID_SYS_DESCR && sys_descr.is_empty() {
            sys_descr = clean;
        } else if oid.as_slice() == OID_HR_DEVICE_DESCR && hr_descr.is_empty() {
            hr_descr = clean;
        } else if (oid.as_slice() == OID_PWG_DEVICE_ID || oid.as_slice() == OID_HP_DEVICE_ID)
            && device_id.is_empty()
        {
            device_id = clean;
        }
    }

    let make_model = if !hr_descr.is_empty() {
        hr_descr
    } else if !sys_descr.is_empty() {
        sys_descr
    } else {
        "Unknown".to_string()
    };
    (make_model, device_id)
}

/// Format a printable URI for a discovered host + open port/scheme.
fn format_printer_uri(ip: IpAddr, port: u16, scheme: &str) -> String {
    let host = match ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => format!("[{v6}]"),
    };
    match scheme {
        "socket" => {
            if port == 9100 {
                format!("socket://{host}")
            } else {
                format!("socket://{host}:{port}")
            }
        }
        "ipp" => {
            if port == 631 {
                format!("ipp://{host}/ipp/print")
            } else {
                format!("ipp://{host}:{port}/ipp/print")
            }
        }
        "lpd" => {
            if port == 515 {
                format!("lpd://{host}/PASSTHRU")
            } else {
                format!("lpd://{host}:{port}/PASSTHRU")
            }
        }
        other => format!("{other}://{host}:{port}"),
    }
}

/// Probe candidate printer TCP ports on `ip` after verifying SSRF policy.
fn probe_printer_uri(
    ip: IpAddr,
    ports: &[(u16, &str)],
    timeout: Duration,
    ssrf: SsrfPolicy,
) -> Option<String> {
    if ssrf.check_ip(ip).is_err() {
        return None;
    }
    for &(port, scheme) in ports {
        let addr = SocketAddr::new(ip, port);
        if TcpStream::connect_timeout(&addr, timeout).is_ok() {
            return Some(format_printer_uri(ip, port, scheme));
        }
    }
    None
}

/// Draw a fresh random positive 31-bit SNMP request-id from OS CSPRNG (CRYPTO-42).
fn random_req_id() -> Option<i32> {
    let mut bytes = [0u8; 4];
    #[cfg(unix)]
    sys::fill_random(&mut bytes).ok()?;
    let val = i32::from_be_bytes(bytes) & 0x7fff_ffff;
    Some(if val == 0 { 1 } else { val })
}

/// Send a single-OID unicast `SNMPv1` follow-up `GetRequest` to `dest`, looping
/// `recv_from` until `timeout` expires so stray packets from other IPs,
/// mismatched request IDs, or `EINTR` never prematurely abort the query (BUG-123).
fn query_single_oid(
    dest: SocketAddr,
    community: &[u8],
    req_id: i32,
    oid: &[u32],
    timeout: Duration,
) -> Option<(Vec<u32>, BerValue)> {
    let bind_addr = if dest.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let sock = UdpSocket::bind(bind_addr).ok()?;
    let pkt = build_get_request(community, req_id, &[oid]);
    sock.send_to(&pkt, dest).ok()?;

    let deadline = Instant::now()
        .checked_add(timeout)
        .unwrap_or_else(Instant::now);
    let mut buf = [0u8; 4096];
    loop {
        let remain = deadline.saturating_duration_since(Instant::now());
        if remain.is_zero() {
            return None;
        }
        let _ = sock.set_read_timeout(Some(remain));
        match sock.recv_from(&mut buf) {
            Ok((n, from)) => {
                if from.ip() != dest.ip() {
                    continue;
                }
                let Some(resp) = parse_snmp_response_any_status(&buf[..n], Some(req_id)) else {
                    continue;
                };
                if resp.community.as_bytes() != community {
                    continue;
                }
                if resp.error_status != 0 {
                    return None;
                }
                return resp.varbinds.into_iter().next();
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(ref e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                return None;
            }
            Err(_) => return None,
        }
    }
}

fn resolve_target_addrs(target: &str, snmp_port: u16) -> Vec<SocketAddr> {
    let trimmed = target.trim();
    let stripped = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    if let Ok(ip) = stripped.parse::<IpAddr>() {
        return vec![SocketAddr::new(ip, snmp_port)];
    }
    let dest = if trimmed.contains(':') && !trimmed.starts_with('[') {
        format!("[{trimmed}]:{snmp_port}")
    } else {
        format!("{trimmed}:{snmp_port}")
    };
    dest.to_socket_addrs()
        .map(Iterator::collect)
        .unwrap_or_default()
}

/// Bind IPv4 and/or IPv6 UDP sockets as needed and send single-OID `sysDescr.0`
/// probes with a fresh CSPRNG `req_id` per configured community (CRYPTO-42).
fn send_discovery_probes(
    cfg: &SnmpConfig,
    snmp_port: u16,
) -> (Vec<UdpSocket>, HashMap<i64, String>) {
    let mut v4_targets = Vec::new();
    let mut v6_targets = Vec::new();
    for target in &cfg.addresses {
        for addr in resolve_target_addrs(target, snmp_port) {
            match addr {
                SocketAddr::V4(_) => v4_targets.push(addr),
                SocketAddr::V6(_) => v6_targets.push(addr),
            }
        }
    }

    let v4_sock = if v4_targets.is_empty() {
        None
    } else if let Ok(s) = UdpSocket::bind("0.0.0.0:0") {
        let _ = s.set_broadcast(true);
        Some(s)
    } else {
        None
    };
    let v6_sock = if v6_targets.is_empty() {
        None
    } else {
        UdpSocket::bind("[::]:0").ok()
    };

    let mut req_communities: HashMap<i64, String> = HashMap::new();
    for community in &cfg.communities {
        let req_id = loop {
            let Some(cand) = random_req_id() else {
                return (Vec::new(), HashMap::new());
            };
            if !req_communities.contains_key(&i64::from(cand)) {
                break cand;
            }
        };
        req_communities.insert(i64::from(req_id), community.clone());
        let pkt = build_get_request(community.as_bytes(), req_id, &[OID_SYS_DESCR]);
        if let Some(s) = &v4_sock {
            for &addr in &v4_targets {
                if cfg.debug_level > 0 {
                    bc::debug(format_args!("snmp: sending GetRequest to {addr}"));
                }
                let _ = s.send_to(&pkt, addr);
            }
        }
        if let Some(s) = &v6_sock {
            for &addr in &v6_targets {
                if cfg.debug_level > 0 {
                    bc::debug(format_args!("snmp: sending GetRequest to {addr}"));
                }
                let _ = s.send_to(&pkt, addr);
            }
        }
    }

    let mut sockets = Vec::new();
    if let Some(s) = v4_sock {
        sockets.push(s);
    }
    if let Some(s) = v6_sock {
        sockets.push(s);
    }
    (sockets, req_communities)
}

/// Phase 1: send single-OID `sysDescr.0` probes across IPv4 and IPv6 sockets
/// and drain UDP responses until `phase1_deadline` (retrying `EINTR` and
/// verifying `req_id` + configured community without blocking on TCP probes).
fn collect_snmp_candidates(
    cfg: &SnmpConfig,
    snmp_port: u16,
    phase1_deadline: Instant,
) -> Vec<(SocketAddr, String, SnmpResponse)> {
    let (sockets, req_communities) = send_discovery_probes(cfg, snmp_port);
    if sockets.is_empty() || req_communities.is_empty() {
        return Vec::new();
    }

    let slice_timeout = if sockets.len() > 1 {
        Duration::from_millis(40)
    } else {
        Duration::from_millis(100)
    };
    let mut seen = HashSet::new();
    let mut candidates = Vec::new();
    let mut buf = [0u8; 4096];

    while Instant::now() < phase1_deadline {
        let mut any_open = false;
        for sock in &sockets {
            let remain = phase1_deadline.saturating_duration_since(Instant::now());
            if remain.is_zero() {
                break;
            }
            let _ = sock.set_read_timeout(Some(remain.min(slice_timeout)));
            loop {
                match sock.recv_from(&mut buf) {
                    Ok((n, from)) => {
                        any_open = true;
                        let ip = from.ip();
                        if seen.contains(&ip) {
                            continue;
                        }
                        let Some(resp) = parse_snmp_response(&buf[..n], None) else {
                            continue;
                        };
                        let Some(expected_comm) = req_communities.get(&resp.request_id) else {
                            continue;
                        };
                        if &resp.community != expected_comm {
                            continue;
                        }
                        seen.insert(ip);
                        candidates.push((from, expected_comm.clone(), resp));
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => {
                        any_open = true;
                    }
                    Err(ref e)
                        if e.kind() == std::io::ErrorKind::WouldBlock
                            || e.kind() == std::io::ErrorKind::TimedOut =>
                    {
                        any_open = true;
                        break;
                    }
                    Err(_) => break,
                }
            }
        }
        if !any_open {
            break;
        }
    }
    candidates
}

/// Discover SNMP responders in two phases bounded by `cfg.max_run_time`:
/// Phase 1 drains all UDP discovery replies (IPv4 + IPv6) with CSPRNG request IDs
/// and configured-community verification; Phase 2 runs deadline-bounded TCP port
/// probes and per-OID unicast follow-ups with fresh random request IDs.
fn discover_with(
    cfg: &SnmpConfig,
    snmp_port: u16,
    probe_ports: &[(u16, &str)],
    probe_timeout: Duration,
    ssrf: SsrfPolicy,
) -> Vec<(String, String, String, String)> {
    let now = Instant::now();
    let overall_deadline = now.checked_add(cfg.max_run_time).unwrap_or(now);
    let phase1_dur = (cfg.max_run_time / 2)
        .max(Duration::from_millis(120))
        .min(cfg.max_run_time);
    let phase1_deadline = now.checked_add(phase1_dur).unwrap_or(overall_deadline);

    let candidates = collect_snmp_candidates(cfg, snmp_port, phase1_deadline);

    let mut found = Vec::new();
    for (from, community, mut resp) in candidates {
        let remain = overall_deadline.saturating_duration_since(Instant::now());
        if remain.is_zero() {
            break;
        }
        let ip = from.ip();
        let tcp_timeout = probe_timeout.min(remain);
        let Some(uri) = probe_printer_uri(ip, probe_ports, tcp_timeout, ssrf) else {
            continue;
        };
        // Individually query optional printer MIB OIDs using fresh CSPRNG request
        // IDs and the verified configured community string (never echoing untrusted input).
        for oid in [OID_HR_DEVICE_DESCR, OID_PWG_DEVICE_ID, OID_HP_DEVICE_ID] {
            let oid_remain = overall_deadline.saturating_duration_since(Instant::now());
            if oid_remain.is_zero() {
                break;
            }
            let Some(follow_id) = random_req_id() else {
                break;
            };
            if let Some(vb) = query_single_oid(
                from,
                community.as_bytes(),
                follow_id,
                oid,
                probe_timeout.min(oid_remain),
            ) {
                resp.varbinds.push(vb);
            }
        }
        let (make_model, device_id) = extract_printer_info(&resp);
        let info = format!("{make_model} ({ip})");
        found.push((uri, make_model, info, device_id));
    }
    found
}

fn discover_to(
    out: &mut impl Write,
    cfg: &SnmpConfig,
    snmp_port: u16,
    probe_ports: &[(u16, &str)],
    probe_timeout: Duration,
    ssrf: SsrfPolicy,
) -> i32 {
    for (uri, make_model, info, device_id) in
        discover_with(cfg, snmp_port, probe_ports, probe_timeout, ssrf)
    {
        let _ = bc::report_to(out, "network", &uri, &make_model, &info, Some(&device_id));
    }
    bc::code::OK
}

fn print_reject(inv: &bc::Invocation) -> i32 {
    bc::error(format_args!(
        "snmp: {} is a discovery backend, not a print transport",
        bc::redact_uri(&inv.device_uri)
    ));
    bc::code::FAILED
}

fn main() {
    bc::run(
        || {
            let override_path = env::var("SNMP_CONF").ok().map(PathBuf::from);
            let server_root = env::var("CUPS_SERVERROOT").ok().map(PathBuf::from);
            let cfg = load_snmp_conf(override_path.as_deref(), server_root.as_deref());
            discover_to(
                &mut std::io::stdout().lock(),
                &cfg,
                161,
                DEFAULT_PROBE_PORTS,
                Duration::from_millis(400),
                SsrfPolicy::from_env(),
            )
        },
        |inv| print_reject(&inv),
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    fn build_get_response(
        community: &[u8],
        req_id: i32,
        error_status: i32,
        varbinds: &[(&[u32], &[u8])],
    ) -> Vec<u8> {
        let mut vb_list = Vec::new();
        for (oid, val) in varbinds {
            let mut vb = encode_oid(oid);
            vb.extend_from_slice(&encode_tlv(0x04, val));
            vb_list.extend_from_slice(&encode_tlv(0x30, &vb));
        }
        let mut pdu = Vec::new();
        pdu.extend_from_slice(&encode_int(req_id));
        pdu.extend_from_slice(&encode_int(error_status));
        pdu.extend_from_slice(&encode_int(0));
        pdu.extend_from_slice(&encode_tlv(0x30, &vb_list));

        let mut msg = Vec::new();
        msg.extend_from_slice(&encode_int(0)); // v1
        msg.extend_from_slice(&encode_tlv(0x04, community));
        msg.extend_from_slice(&encode_tlv(0xa2, &pdu)); // GetResponse-PDU
        encode_tlv(0x30, &msg)
    }

    #[test]
    fn snmp_conf_parsing_and_loading() {
        let text = "
            # Sample snmp.conf
            Address @LOCAL
            Address 192.168.1.255
            Address @IF(eth0)
            Community private
            Community public
            DebugLevel 2
            MaxRunTime 15
        ";
        let cfg = parse_snmp_conf(text);
        assert_eq!(cfg.addresses, vec!["255.255.255.255", "192.168.1.255"]);
        assert_eq!(cfg.communities, vec!["private", "public"]);
        assert_eq!(cfg.debug_level, 2);
        assert_eq!(cfg.max_run_time, Duration::from_secs(15));

        let def = parse_snmp_conf("# empty\n");
        assert_eq!(def, SnmpConfig::default());

        let dir = env::temp_dir().join(format!("pw-snmp-conf-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let conf_file = dir.join("snmp.conf");
        std::fs::write(&conf_file, "Community corp\nMaxRunTime 2\n").unwrap();
        let loaded = load_snmp_conf(Some(&conf_file), None);
        assert_eq!(loaded.communities, vec!["corp"]);
        let loaded2 = load_snmp_conf(None, Some(&dir));
        assert_eq!(loaded2.communities, vec!["corp"]);
        let fallback = load_snmp_conf(Some(&dir.join("missing")), None);
        assert_eq!(fallback, SnmpConfig::default());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ber_decoder_ignores_community_and_decodes_long_lengths() {
        let long_descr = "HP LaserJet Enterprise M608 ".repeat(8); // > 128 bytes (long BER len!)
        let pkt = build_get_response(
            b"public",
            42,
            0,
            &[
                (OID_SYS_DESCR, long_descr.as_bytes()),
                (OID_PWG_DEVICE_ID, b"MFG:HP;MDL:M608;CMD:PDF;"),
            ],
        );
        let resp = parse_snmp_response(&pkt, Some(42)).unwrap();
        assert_eq!(resp.community, "public");
        assert_eq!(resp.request_id, 42);
        let (mm, devid) = extract_printer_info(&resp);
        assert!(mm.starts_with("HP LaserJet Enterprise M608"));
        assert!(!mm.eq("public"));
        assert_eq!(devid, "MFG:HP;MDL:M608;CMD:PDF;");

        // Mismatched req_id or nonzero error_status rejected.
        assert!(parse_snmp_response(&pkt, Some(99)).is_none());
        let err_pkt = build_get_response(b"public", 42, 2, &[]);
        assert!(parse_snmp_response(&err_pkt, Some(42)).is_none());

        // Malformed / truncated packets rejected without panics.
        for bad in [
            &[][..],
            &[0x30, 0x80][..],
            &[0x30, 0x05, 0x02, 0x01][..],
            &[0x05, 0x01, 0x00][..],
            &[0x06, 0x02, 0x2b, 0x81][..],
        ] {
            assert!(parse_snmp_response(bad, None).is_none());
        }

        // Negative int, Other tag (Counter32 = 0x41), Null, & OID arc edge cases.
        let neg = encode_int(-1);
        assert_eq!(decode_ber(&neg, 0).unwrap().0, BerValue::Integer(-1));
        assert_eq!(decode_ber(&[0x05, 0x00], 0).unwrap().0, BerValue::Null);
        assert_eq!(
            decode_ber(&[0x41, 0x01, 0x2a], 0).unwrap().0,
            BerValue::Other(0x41, vec![0x2a])
        );
        assert!(decode_ber(&[0x02, 0x00], 0).is_none()); // empty int
        assert!(decode_ber(&[0x06, 0x00], 0).is_none()); // empty oid
        assert!(decode_ber(&[0x30, 0x00], MAX_BER_DEPTH + 1).is_none());
        assert_eq!(decode_oid(&[0x05]).unwrap(), vec![0, 5]);
        assert_eq!(decode_oid(&[0x55]).unwrap(), vec![2, 5]);
        // Request encoding round-trips cleanly.
        let req = build_get_request(b"public", 123, &[OID_SYS_DESCR, OID_HP_DEVICE_ID]);
        assert!(decode_ber(&req, 0).is_some());
        // Non-GetResponse PDU (GetRequest = 0xa0) rejected by parse_snmp_response.
        assert!(parse_snmp_response(&req, None).is_none());
        // Unsupported SNMP version (v3 = 3) rejected.
        let mut bad_ver = Vec::new();
        bad_ver.extend_from_slice(&encode_int(3));
        bad_ver.extend_from_slice(&encode_tlv(0x04, b"public"));
        bad_ver.extend_from_slice(&encode_tlv(0xa2, &[]));
        assert!(parse_snmp_response(&encode_tlv(0x30, &bad_ver), None).is_none());
        // Missing varbind descr falls back to "Unknown".
        let empty_resp = SnmpResponse {
            community: "public".into(),
            request_id: 1,
            error_status: 0,
            varbinds: vec![(OID_SYS_DESCR.to_vec(), BerValue::Null)],
        };
        assert_eq!(
            extract_printer_info(&empty_resp),
            ("Unknown".into(), String::new())
        );
        // Unknown scheme fallback in format_printer_uri & closed port probe returns None.
        let lo: IpAddr = "127.0.0.1".parse().unwrap();
        assert_eq!(
            format_printer_uri(lo, 9999, "custom"),
            "custom://127.0.0.1:9999"
        );
        let closed = TcpListener::bind("127.0.0.1:0").unwrap();
        let closed_port = closed.local_addr().unwrap().port();
        drop(closed);
        assert!(probe_printer_uri(
            lo,
            &[(closed_port, "socket")],
            Duration::from_millis(50),
            SsrfPolicy {
                allow_loopback: true
            },
        )
        .is_none());
        // Malformed snmp.conf line without value is ignored cleanly.
        assert_eq!(
            parse_snmp_conf("Address\nCommunity\n"),
            SnmpConfig::default()
        );
    }

    #[test]
    fn snmp_conf_duplicate_and_unparsable_values() {
        // Duplicate community takes the dedup false path; unparsable levels fall through.
        let cfg = parse_snmp_conf(
            "Community public\nCommunity public\nCommunity private\nDebugLevel banana\nMaxRunTime banana\nBogusKey value\n",
        );
        assert_eq!(
            cfg.communities,
            vec!["public".to_string(), "private".to_string()]
        );
        assert_eq!(cfg.debug_level, 0);
        assert_eq!(cfg.max_run_time, Duration::from_secs(3));
        // No override and no server root resolves the default path.
        let def = load_snmp_conf(None, None);
        assert_ne!(def.addresses, Vec::<String>::new());
        assert_ne!(def.communities, Vec::<String>::new());
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn snmp_response_guards_and_info_extraction() {
        // OID with fewer than two arcs takes the empty-payload path.
        assert_eq!(encode_oid(&[]), encode_tlv(0x06, &[]));
        assert_eq!(encode_oid(&[1]), encode_tlv(0x06, &[]));

        // Wrap a PDU body into a full v1 message envelope.
        let wrap = |pdu: &[u8]| {
            let mut msg = Vec::new();
            msg.extend_from_slice(&encode_int(0));
            msg.extend_from_slice(&encode_tlv(0x04, b"public"));
            msg.extend_from_slice(&encode_tlv(0xa2, pdu));
            encode_tlv(0x30, &msg)
        };
        let seq_of = |items: &[Vec<u8>]| {
            let mut body = Vec::new();
            for it in items {
                body.extend_from_slice(it);
            }
            encode_tlv(0x30, &body)
        };
        let pdu4 = |a: Vec<u8>, b: Vec<u8>, c: Vec<u8>, d: Vec<u8>| {
            let mut p = Vec::new();
            p.extend_from_slice(&a);
            p.extend_from_slice(&b);
            p.extend_from_slice(&c);
            p.extend_from_slice(&d);
            wrap(&p)
        };

        // Not a Sequence at the top level.
        assert!(parse_snmp_response(&encode_int(0), None).is_none());
        // Sequence with fewer than 3 items.
        assert!(
            parse_snmp_response(&seq_of(&[encode_int(0), encode_tlv(0x04, b"public")]), None)
                .is_none()
        );
        // First item is not the version integer.
        assert!(parse_snmp_response(
            &seq_of(&[
                encode_tlv(0x04, b"x"),
                encode_tlv(0x04, b"public"),
                encode_tlv(0xa2, &[]),
            ]),
            None
        )
        .is_none());
        // Second item is not the community string.
        assert!(parse_snmp_response(
            &seq_of(&[encode_int(0), encode_int(0), encode_tlv(0xa2, &[])]),
            None
        )
        .is_none());
        // PDU with fewer than 4 items.
        let mut pdu3 = Vec::new();
        pdu3.extend_from_slice(&encode_int(7));
        pdu3.extend_from_slice(&encode_int(0));
        pdu3.extend_from_slice(&encode_int(0));
        assert!(parse_snmp_response(&wrap(&pdu3), None).is_none());
        // PDU request-id is not an integer.
        assert!(parse_snmp_response(
            &pdu4(
                encode_tlv(0x04, b"x"),
                encode_int(0),
                encode_int(0),
                seq_of(&[]),
            ),
            None
        )
        .is_none());
        // PDU error-status is not an integer.
        assert!(parse_snmp_response(
            &pdu4(
                encode_int(7),
                encode_tlv(0x04, b"x"),
                encode_int(0),
                seq_of(&[]),
            ),
            None
        )
        .is_none());
        // PDU varbind list is not a Sequence.
        assert!(parse_snmp_response(
            &pdu4(encode_int(7), encode_int(0), encode_int(0), encode_int(0)),
            None
        )
        .is_none());
        // No expected request id skips the id check entirely.
        let pkt = build_get_response(b"public", 42, 0, &[(OID_SYS_DESCR, b"Acme")]);
        let resp = parse_snmp_response(&pkt, None).expect("valid response");
        assert_eq!(resp.request_id, 42);
        assert_eq!(resp.varbinds.len(), 1);

        // Malformed varbinds are skipped, not fatal.
        let int_vb = pdu4(
            encode_int(7),
            encode_int(0),
            encode_int(0),
            seq_of(&[encode_int(5)]),
        );
        let resp = parse_snmp_response(&int_vb, None).unwrap();
        assert_eq!(resp.varbinds.len(), 0);
        let short_pair = pdu4(
            encode_int(7),
            encode_int(0),
            encode_int(0),
            seq_of(&[seq_of(&[encode_oid(OID_SYS_DESCR)])]),
        );
        let resp = parse_snmp_response(&short_pair, None).unwrap();
        assert_eq!(resp.varbinds.len(), 0);
        let non_oid_pair = pdu4(
            encode_int(7),
            encode_int(0),
            encode_int(0),
            seq_of(&[seq_of(&[encode_int(1), encode_tlv(0x04, b"x")])]),
        );
        let resp = parse_snmp_response(&non_oid_pair, None).unwrap();
        assert_eq!(resp.varbinds.len(), 0);

        // Extraction: empty descr skipped, hr descr wins, unknown OID ignored.
        let pkt = build_get_response(
            b"public",
            1,
            0,
            &[
                (OID_SYS_DESCR, b""),
                (OID_HR_DEVICE_DESCR, b"HR Model 9"),
                (&[1, 3, 6, 1, 2, 1, 99], b"mystery"),
                (OID_SYS_DESCR, b"Acme 3000"),
            ],
        );
        let resp = parse_snmp_response(&pkt, None).unwrap();
        let (model, device_id) = extract_printer_info(&resp);
        assert_eq!(model, "HR Model 9");
        assert_eq!(device_id, "");
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn format_uri_and_live_udp_discovery_with_port_probe() {
        let v4: IpAddr = "192.168.1.20".parse().unwrap();
        let v6: IpAddr = "2001:db8::5".parse().unwrap();
        assert_eq!(
            format_printer_uri(v4, 9100, "socket"),
            "socket://192.168.1.20"
        );
        assert_eq!(
            format_printer_uri(v4, 631, "ipp"),
            "ipp://192.168.1.20/ipp/print"
        );
        assert_eq!(
            format_printer_uri(v4, 515, "lpd"),
            "lpd://192.168.1.20/PASSTHRU"
        );
        assert_eq!(
            format_printer_uri(v6, 9100, "socket"),
            "socket://[2001:db8::5]"
        );
        assert_eq!(
            format_printer_uri(v4, 9101, "socket"),
            "socket://192.168.1.20:9101"
        );
        assert_eq!(
            format_printer_uri(v4, 8631, "ipp"),
            "ipp://192.168.1.20:8631/ipp/print"
        );
        assert_eq!(
            format_printer_uri(v4, 5150, "lpd"),
            "lpd://192.168.1.20:5150/PASSTHRU"
        );

        // Metadata IP is blocked by SSRF before probing.
        assert!(probe_printer_uri(
            "169.254.169.254".parse().unwrap(),
            DEFAULT_PROBE_PORTS,
            Duration::from_millis(50),
            SsrfPolicy {
                allow_loopback: true
            },
        )
        .is_none());

        // Mock UDP SNMP responder + mock TCP printer port.
        let tcp_printer = TcpListener::bind("127.0.0.1:0").unwrap();
        let printer_port = tcp_printer.local_addr().unwrap().port();
        let udp_srv = UdpSocket::bind("127.0.0.1:0").unwrap();
        let snmp_port = udp_srv.local_addr().unwrap().port();
        let _ = udp_srv.set_read_timeout(Some(Duration::from_secs(2)));

        let t = thread::spawn(move || {
            let mut buf = [0u8; 1024];
            // 1. Initial discovery broadcast receives single-OID sysDescr request.
            let (n, from) = udp_srv.recv_from(&mut buf).unwrap();
            let (BerValue::Sequence(top), _) = decode_ber(&buf[..n], 0).unwrap() else {
                panic!("expected sequence");
            };
            let BerValue::Context(0xa0, pdu) = &top[2] else {
                panic!("expected GetRequest");
            };
            let BerValue::Integer(disc_rid) = pdu[0] else {
                panic!("expected integer req_id");
            };
            let disc_rid_i32 = i32::try_from(disc_rid).unwrap();
            assert!(disc_rid_i32 > 0);
            let BerValue::Sequence(vbs) = &pdu[3] else {
                panic!("expected varbind list");
            };
            // Must broadcast single-OID sysDescr.0 (not multi-OID).
            assert_eq!(vbs.len(), 1);

            // First send a bogus wrong-reqid packet to verify premature `seen.insert` does NOT drop host!
            let bogus = build_get_response(b"public", disc_rid_i32.wrapping_add(1), 0, &[]);
            udp_srv.send_to(&bogus, from).unwrap();

            // CRYPTO-42: also send a packet with matching req_id but WRONG community -> must be ignored!
            let spoofed_comm = build_get_response(
                b"attacker-community",
                disc_rid_i32,
                0,
                &[(OID_SYS_DESCR, b"Spoofed Printer")],
            );
            udp_srv.send_to(&spoofed_comm, from).unwrap();

            // Then send real sysDescr.0 response matching both random req_id and configured community.
            let reply = build_get_response(
                b"public",
                disc_rid_i32,
                0,
                &[(OID_SYS_DESCR, b"Brother \"HL-L2350DW\"\nnetwork evil://x")],
            );
            udp_srv.send_to(&reply, from).unwrap();

            let _ = tcp_printer.accept();

            // 2. Answer the 3 individual unicast follow-up OID queries:
            //    - OID_HR_DEVICE_DESCR -> noSuchName (error-status = 2)
            //    - OID_PWG_DEVICE_ID   -> valid IEEE-1284 ID
            //    - OID_HP_DEVICE_ID    -> noSuchName (error-status = 2)
            for _ in 0..3 {
                let (m, qfrom) = udp_srv.recv_from(&mut buf).unwrap();
                let (BerValue::Sequence(qtop), _) = decode_ber(&buf[..m], 0).unwrap() else {
                    continue;
                };
                let BerValue::Context(0xa0, qpdu) = &qtop[2] else {
                    continue;
                };
                let BerValue::Integer(qrid) = qpdu[0] else {
                    continue;
                };
                let BerValue::Sequence(qvbs) = &qpdu[3] else {
                    continue;
                };
                let BerValue::Sequence(qpair) = &qvbs[0] else {
                    continue;
                };
                let BerValue::ObjectIdentifier(queried_oid) = &qpair[0] else {
                    continue;
                };
                let qrid_i32 = i32::try_from(qrid).unwrap();
                let resp_pkt = if queried_oid.as_slice() == OID_PWG_DEVICE_ID {
                    build_get_response(
                        b"public",
                        qrid_i32,
                        0,
                        &[(OID_PWG_DEVICE_ID, b"MFG:Brother;MDL:HL-L2350DW;")],
                    )
                } else {
                    // Simulate SNMPv1 printer returning error-status=2 (noSuchName) for unsupported OIDs!
                    build_get_response(b"public", qrid_i32, 2, &[(queried_oid.as_slice(), b"")])
                };
                udp_srv.send_to(&resp_pkt, qfrom).unwrap();
            }
        });

        let cfg = SnmpConfig {
            addresses: vec!["127.0.0.1".into()],
            communities: vec!["public".into()],
            debug_level: 1,
            max_run_time: Duration::from_millis(350),
        };
        let mut out = Vec::new();
        let rc = discover_to(
            &mut out,
            &cfg,
            snmp_port,
            &[(printer_port, "socket")],
            Duration::from_millis(500),
            SsrfPolicy {
                allow_loopback: true,
            },
        );
        assert_eq!(rc, bc::code::OK);
        t.join().unwrap();

        let text = String::from_utf8(out).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 1);
        assert!(lines[0].starts_with(&format!("network socket://127.0.0.1:{printer_port} ")));
        assert!(!lines[0].contains("snmp://"));
        assert!(lines[0].contains("Brother HL-L2350DW"));
        assert!(lines[0].contains("MFG:Brother;MDL:HL-L2350DW;"));

        // Print mode rejects snmp:// URI cleanly.
        let inv = bc::Invocation {
            job_id: 1,
            user: "u".into(),
            title: "t".into(),
            copies: 1,
            options: String::new(),
            file: None,
            device_uri: "snmp://192.168.1.20".into(),
        };
        assert_eq!(print_reject(&inv), bc::code::FAILED);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn crypto42_bug100_bug123_oid_vlq_stray_packet_ipv6_and_community_guard() {
        // BUG-123: multi-byte first BER OID subidentifier (`2.48` -> 128 = 0x81 0x00, `2.999` -> 1079 = 0x88 0x37).
        assert_eq!(decode_oid(&[0x81, 0x00]).unwrap(), vec![2, 48]);
        assert_eq!(decode_oid(&[0x88, 0x37, 0x03]).unwrap(), vec![2, 999, 3]);
        // Non-minimal leading 0x80 rejected.
        assert!(decode_oid(&[0x80, 0x2b]).is_none());
        // Round-trip `encode_oid` -> `decode_oid` for `2.48`, `2.999`, and SHA-256 OID.
        for oid in [
            vec![2, 48],
            vec![2, 999, 1, 2],
            vec![2, 16, 840, 1, 101, 3, 4, 2, 1],
        ] {
            let encoded = encode_oid(&oid);
            let (BerValue::ObjectIdentifier(decoded), rem) = decode_ber(&encoded, 0).unwrap()
            else {
                panic!("expected OID");
            };
            assert_eq!(rem, []);
            assert_eq!(decoded, oid);
        }

        // CRYPTO-42: random_req_id generates positive CSPRNG IDs (not constant 0x7054_6c75).
        let ids: HashSet<i32> = (0..16).map(|_| random_req_id().unwrap()).collect();
        assert!(ids.len() > 1);
        assert!(ids.iter().all(|&id| id > 0));

        // BUG-123: `query_single_oid` ignores stray packets (wrong req_id / wrong community / wrong IP)
        // and continues looping until receiving the valid response.
        let srv_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let srv_addr = srv_sock.local_addr().unwrap();
        let _ = srv_sock.set_read_timeout(Some(Duration::from_secs(2)));
        let t_stray = thread::spawn(move || {
            let mut buf = [0u8; 1024];
            let (n, from) = srv_sock.recv_from(&mut buf).unwrap();
            let (BerValue::Sequence(top), _) = decode_ber(&buf[..n], 0).unwrap() else {
                panic!("expected sequence");
            };
            let BerValue::Context(0xa0, pdu) = &top[2] else {
                panic!("expected GetRequest");
            };
            let BerValue::Integer(rid) = pdu[0] else {
                panic!("expected integer req_id");
            };
            let rid = i32::try_from(rid).unwrap();
            // Send wrong req_id, then wrong community, then real response!
            let wrong_id = build_get_response(
                b"secret",
                rid.wrapping_add(5),
                0,
                &[(OID_PWG_DEVICE_ID, b"BAD1")],
            );
            srv_sock.send_to(&wrong_id, from).unwrap();
            let wrong_comm = build_get_response(b"public", rid, 0, &[(OID_PWG_DEVICE_ID, b"BAD2")]);
            srv_sock.send_to(&wrong_comm, from).unwrap();
            let good = build_get_response(
                b"secret",
                rid,
                0,
                &[(OID_PWG_DEVICE_ID, b"MFG:Real;MDL:OK;")],
            );
            srv_sock.send_to(&good, from).unwrap();
        });
        let vb = query_single_oid(
            srv_addr,
            b"secret",
            random_req_id().unwrap(),
            OID_PWG_DEVICE_ID,
            Duration::from_secs(1),
        )
        .unwrap();
        assert_eq!(vb.0, OID_PWG_DEVICE_ID);
        assert_eq!(vb.1, BerValue::OctetString(b"MFG:Real;MDL:OK;".to_vec()));
        t_stray.join().unwrap();

        // BUG-100: IPv6 discovery over `[::]:0` works end-to-end when loopback IPv6 is available.
        if let (Ok(tcp6), Ok(udp6)) = (TcpListener::bind("[::1]:0"), UdpSocket::bind("[::1]:0")) {
            let printer_port6 = tcp6.local_addr().unwrap().port();
            let snmp_port6 = udp6.local_addr().unwrap().port();
            let _ = udp6.set_read_timeout(Some(Duration::from_secs(2)));
            let t6 = thread::spawn(move || {
                let mut buf = [0u8; 1024];
                let (n, from) = udp6.recv_from(&mut buf).unwrap();
                let (BerValue::Sequence(top), _) = decode_ber(&buf[..n], 0).unwrap() else {
                    panic!("expected sequence");
                };
                let BerValue::Context(0xa0, pdu) = &top[2] else {
                    panic!("expected GetRequest");
                };
                let BerValue::Integer(rid) = pdu[0] else {
                    panic!("expected req_id");
                };
                let reply = build_get_response(
                    b"v6comm",
                    i32::try_from(rid).unwrap(),
                    0,
                    &[(OID_SYS_DESCR, b"IPv6 Laser Printer")],
                );
                udp6.send_to(&reply, from).unwrap();
                let _ = tcp6.accept();
                // Reply noSuchName to the 3 follow-up OIDs so Phase 2 finishes fast.
                for _ in 0..3 {
                    if let Ok((m, qfrom)) = udp6.recv_from(&mut buf) {
                        if let Some((BerValue::Sequence(qtop), _)) = decode_ber(&buf[..m], 0) {
                            if let BerValue::Context(0xa0, qpdu) = &qtop[2] {
                                if let BerValue::Integer(qrid) = qpdu[0] {
                                    let ns = build_get_response(
                                        b"v6comm",
                                        i32::try_from(qrid).unwrap(),
                                        2,
                                        &[],
                                    );
                                    let _ = udp6.send_to(&ns, qfrom);
                                }
                            }
                        }
                    }
                }
            });
            let cfg6 = SnmpConfig {
                addresses: vec!["::1".into()],
                communities: vec!["v6comm".into()],
                debug_level: 0,
                max_run_time: Duration::from_millis(350),
            };
            let found6 = discover_with(
                &cfg6,
                snmp_port6,
                &[(printer_port6, "lpd")],
                Duration::from_millis(250),
                SsrfPolicy {
                    allow_loopback: true,
                },
            );
            t6.join().unwrap();
            assert_eq!(found6.len(), 1);
            assert_eq!(found6[0].0, format!("lpd://[::1]:{printer_port6}/PASSTHRU"));
            assert_eq!(found6[0].1, "IPv6 Laser Printer");
        }
    }

    #[test]
    fn resolve_target_timeouts_malformed_duplicates_and_no_open_port() {
        // `resolve_target_addrs`: hostname lookup, colon-containing non-IP, and invalid host.
        assert_ne!(
            resolve_target_addrs("localhost", 161),
            [] as [SocketAddr; 0]
        );
        assert_eq!(
            resolve_target_addrs("not:an:ip:literal", 161),
            [] as [SocketAddr; 0]
        );
        assert_eq!(
            resolve_target_addrs("[::1]", 161),
            vec!["[::1]:161".parse().unwrap()]
        );

        // Empty address list returns empty candidates immediately (`sockets.is_empty()`).
        let empty_cfg = SnmpConfig {
            addresses: Vec::new(),
            communities: vec!["public".into()],
            debug_level: 0,
            max_run_time: Duration::from_millis(100),
        };
        assert_eq!(
            collect_snmp_candidates(&empty_cfg, 161, Instant::now() + Duration::from_millis(50)),
            [] as [(SocketAddr, String, SnmpResponse); 0]
        );

        // `query_single_oid`: zero timeout and read timeout against silent socket both return None.
        let silent = UdpSocket::bind("127.0.0.1:0").unwrap();
        let silent_addr = silent.local_addr().unwrap();
        assert!(
            query_single_oid(silent_addr, b"public", 42, OID_SYS_DESCR, Duration::ZERO).is_none()
        );
        assert!(query_single_oid(
            silent_addr,
            b"public",
            43,
            OID_SYS_DESCR,
            Duration::from_millis(25),
        )
        .is_none());

        // Discovery edge cases: malformed UDP reply, duplicate valid reply from same IP,
        // closed TCP probe port (`probe_printer_uri` -> None), and dual v4+v6 with debug_level=1.
        let udp_srv = UdpSocket::bind("127.0.0.1:0").unwrap();
        let snmp_port = udp_srv.local_addr().unwrap().port();
        let _ = udp_srv.set_read_timeout(Some(Duration::from_secs(2)));
        let closed_tcp = TcpListener::bind("127.0.0.1:0").unwrap();
        let closed_port = closed_tcp.local_addr().unwrap().port();
        drop(closed_tcp);

        let srv_t = thread::spawn(move || {
            let mut buf = [0u8; 1024];
            if let Ok((n, from)) = udp_srv.recv_from(&mut buf) {
                // Send malformed BER garbage first (skipped by `parse_snmp_response`).
                let _ = udp_srv.send_to(b"\xff\x00\x01", from);
                if let Some((BerValue::Sequence(top), _)) = decode_ber(&buf[..n], 0) {
                    if let BerValue::Context(0xa0, pdu) = &top[2] {
                        if let BerValue::Integer(rid) = pdu[0] {
                            let ok = build_get_response(
                                b"public",
                                i32::try_from(rid).unwrap(),
                                0,
                                &[(OID_SYS_DESCR, b"Duplicate Responder")],
                            );
                            // Send twice so the second triggers `seen.contains(&ip)`.
                            let _ = udp_srv.send_to(&ok, from);
                            let _ = udp_srv.send_to(&ok, from);
                        }
                    }
                }
            }
        });

        let cfg = SnmpConfig {
            addresses: vec!["127.0.0.1".into(), "::1".into()],
            communities: vec!["public".into()],
            debug_level: 1,
            max_run_time: Duration::from_millis(160),
        };
        let found = discover_with(
            &cfg,
            snmp_port,
            &[(closed_port, "socket")],
            Duration::from_millis(50),
            SsrfPolicy {
                allow_loopback: true,
            },
        );
        srv_t.join().unwrap();
        assert_eq!(found, [] as [(String, String, String, String); 0]);
    }
}
