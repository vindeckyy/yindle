//! `usb` backend — USB printer transport (`backend/usb.c`-equivalent).
//!
//! `usb://<make>/<model>?serial=<ser>` resolves a `/dev/usb/lp*` or
//! `/dev/usblp*` node matching the printer's IEEE-1284 device ID;
//! `usb:///dev/usb/lpN` addresses a node directly.
//!
//! Security hardening:
//!  * Validates direct and resolved nodes via canonical `/dev/usb/lp*` /
//!    `/dev/usblp*` prefix + `O_NOFOLLOW | O_NOCTTY` + `fstat` `S_ISCHR`.
//!  * Sanitizes all IEEE-1284 discovery strings via `backend_common`.

use backend_common as bc;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;

const ALLOWED_USB_PREFIXES: &[&str] = &["/dev/usb/lp", "/dev/usblp"];

/// One discovered USB printer node with its IEEE-1284 id fields.
#[derive(Debug, Clone, PartialEq, Eq)]
struct UsbDev {
    node: String,  // /dev/usb/lpN
    devid: String, // MFG:..;MDL:..;...
    uri: String,   // usb://mfg/mdl?serial=s
    make_model: String,
    info: String,
}

/// Parse `MFG:x;MDL:y;SER:z;` IEEE-1284 device-id strings (exact key match).
fn id_field<'a>(id: &'a str, key: &str) -> Option<&'a str> {
    id.split(';')
        .filter_map(|f| f.split_once(':'))
        .find(|(k, _)| k.trim().eq_ignore_ascii_case(key))
        .map(|(_, v)| v.trim())
        .filter(|v| !v.is_empty())
}

fn is_usb_lp_name(name: &str, in_dev_usb: bool) -> bool {
    let digits = if in_dev_usb {
        name.strip_prefix("lp")
    } else {
        name.strip_prefix("usblp")
    };
    digits.is_some_and(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()))
}

fn enumerate_in(
    dev_usb_dir: &Path,
    dev_dir: &Path,
    usbmisc_sysfs: &Path,
    usb_sysfs: &Path,
) -> Vec<UsbDev> {
    let mut out = Vec::new();
    for (dir, in_dev_usb) in [(dev_usb_dir, true), (dev_dir, false)] {
        let Ok(rd) = std::fs::read_dir(dir) else {
            continue;
        };
        let mut entries: Vec<_> = rd.flatten().collect();
        entries.sort_by_key(std::fs::DirEntry::file_name);
        for e in entries {
            let name = e.file_name().to_string_lossy().into_owned();
            if !is_usb_lp_name(&name, in_dev_usb) {
                continue;
            }
            let node = e.path().to_string_lossy().into_owned();
            let devid = [
                usbmisc_sysfs.join(format!("{name}/device/ieee1284_id")),
                usb_sysfs.join(format!("{name}/device/ieee1284_id")),
            ]
            .iter()
            .find_map(|cand| std::fs::read_to_string(cand).ok())
            .map_or_else(String::new, |v| bc::sanitize_field(v.trim()));

            let mfg = id_field(&devid, "MFG")
                .or_else(|| id_field(&devid, "MANUFACTURER"))
                .unwrap_or("Unknown");
            let mdl = id_field(&devid, "MDL")
                .or_else(|| id_field(&devid, "MODEL"))
                .unwrap_or("Unknown");
            let ser = id_field(&devid, "SER")
                .or_else(|| id_field(&devid, "SERN"))
                .unwrap_or("");
            let make_model = format!("{mfg} {mdl}");
            let uri = if ser.is_empty() {
                format!(
                    "usb://{}/{}",
                    bc::percent_encode(mfg),
                    bc::percent_encode(mdl)
                )
            } else {
                format!(
                    "usb://{}/{}?serial={}",
                    bc::percent_encode(mfg),
                    bc::percent_encode(mdl),
                    bc::percent_encode(ser)
                )
            };
            out.push(UsbDev {
                node,
                devid,
                uri,
                make_model: make_model.clone(),
                info: format!("{make_model} ({name})"),
            });
        }
    }
    out
}

/// Outcome of resolving a `usb://` device URI.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ResolveOutcome {
    /// Resolved to a concrete `/dev/...` node path.
    Found(String),
    /// Syntactically valid logical `usb://make/model[?serial=...]` URI whose
    /// printer is not currently attached (`CUPS_BACKEND_RETRY`, BUG-101).
    NotAttached,
    /// Invalid scheme, traversal, control characters, or empty make/model (`CUPS_BACKEND_FAILED`).
    InvalidUri,
}

/// Resolve a `usb://` URI to a device node path: direct `/dev/...` path or
/// make/model/serial match against discovered devices (case-insensitive scheme, BUG-123).
fn resolve_node(uri: &str, devices: &[UsbDev]) -> ResolveOutcome {
    let Some((scheme, rest)) = uri.split_once("://") else {
        return ResolveOutcome::InvalidUri;
    };
    if !scheme.eq_ignore_ascii_case("usb") {
        return ResolveOutcome::InvalidUri;
    }
    if rest.starts_with('/') {
        let direct = rest.split(['?', '#']).next().unwrap_or(rest);
        let decoded = bc::percent_decode(direct);
        if bc::validate_no_traversal(&decoded).is_err() {
            return ResolveOutcome::InvalidUri;
        }
        return ResolveOutcome::Found(decoded);
    }
    let (path, query) = rest.split_once('?').map_or((rest, ""), |(p, q)| (p, q));
    let mut seg = path.split('/');
    let mfg = bc::percent_decode(seg.next().unwrap_or_default());
    let mdl = bc::percent_decode(seg.next().unwrap_or_default());
    if (mfg.is_empty() && mdl.is_empty())
        || mfg.chars().any(char::is_control)
        || mdl.chars().any(char::is_control)
    {
        return ResolveOutcome::InvalidUri;
    }
    let want_serial = query
        .split(['&', '+'])
        .find_map(|kv| {
            let (k, v) = kv.split_once('=')?;
            k.eq_ignore_ascii_case("serial").then_some(v)
        })
        .map(bc::percent_decode);
    if want_serial
        .as_deref()
        .is_some_and(|s| s.chars().any(char::is_control))
    {
        return ResolveOutcome::InvalidUri;
    }

    for d in devices {
        let dmfg = id_field(&d.devid, "MFG")
            .or_else(|| id_field(&d.devid, "MANUFACTURER"))
            .unwrap_or_default();
        let dmdl = id_field(&d.devid, "MDL")
            .or_else(|| id_field(&d.devid, "MODEL"))
            .unwrap_or_default();
        let dser = id_field(&d.devid, "SER")
            .or_else(|| id_field(&d.devid, "SERN"))
            .unwrap_or_default();
        if !mfg.is_empty() && !dmfg.eq_ignore_ascii_case(&mfg) {
            continue;
        }
        if !mdl.is_empty() && !dmdl.eq_ignore_ascii_case(&mdl) {
            continue;
        }
        if let Some(s) = &want_serial {
            if !dser.eq_ignore_ascii_case(s) {
                continue;
            }
        }
        return ResolveOutcome::Found(d.node.clone());
    }
    ResolveOutcome::NotAttached
}

fn discover_to(
    out: &mut impl Write,
    dev_usb_dir: &Path,
    dev_dir: &Path,
    usbmisc_sysfs: &Path,
    usb_sysfs: &Path,
) -> i32 {
    for d in enumerate_in(dev_usb_dir, dev_dir, usbmisc_sysfs, usb_sysfs) {
        let _ = bc::report_to(
            out,
            "direct",
            &d.uri,
            &d.make_model,
            &d.info,
            Some(&d.devid),
        );
    }
    bc::code::OK
}

fn stream_to_writer(doc: &mut impl Read, dev: &mut impl Write) -> i32 {
    let mut buf = [0u8; 8192];
    loop {
        match doc.read(&mut buf) {
            Ok(0) => return bc::code::OK,
            Ok(n) => {
                if let Err(e) = dev.write_all(&buf[..n]) {
                    bc::error(format_args!("usb: write failed: {e}"));
                    return bc::code::RETRY;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => {
                bc::error(format_args!("usb: read failed: {e}"));
                return bc::code::FAILED;
            }
        }
    }
}

fn stream_inv_to_writer(inv: &bc::Invocation, dev: &mut impl Write) -> i32 {
    if let Some(doc_path) = &inv.file {
        let mut file = match File::open(doc_path) {
            Ok(f) => f,
            Err(e) => {
                bc::error(format_args!("usb: open document: {e}"));
                return bc::code::FAILED;
            }
        };
        let copies = inv.copies.max(1);
        for copy_idx in 0..copies {
            if copy_idx > 0 {
                if let Err(e) = file.seek(SeekFrom::Start(0)) {
                    bc::error(format_args!("usb: rewind document for copy: {e}"));
                    return bc::code::FAILED;
                }
            }
            let rc = stream_to_writer(&mut file, dev);
            if rc != bc::code::OK {
                return rc;
            }
        }
        bc::code::OK
    } else {
        let mut stdin = io::stdin();
        stream_to_writer(&mut stdin, dev)
    }
}

fn print_with(inv: &bc::Invocation, devices: &[UsbDev], allowed_prefixes: &[&str]) -> i32 {
    let redacted = bc::redact_uri(&inv.device_uri);
    let node = match resolve_node(&inv.device_uri, devices) {
        ResolveOutcome::Found(n) => n,
        ResolveOutcome::NotAttached => {
            bc::error(format_args!(
                "usb: printer {redacted} is not currently attached"
            ));
            return bc::code::RETRY;
        }
        ResolveOutcome::InvalidUri => {
            bc::error(format_args!("usb: bad device-uri {redacted}"));
            return bc::code::FAILED;
        }
    };
    let safe_node = bc::sanitize_field(&node);
    bc::info(format_args!("usb: opening {safe_node}"));
    let mut dev =
        match bc::open_char_device_with_prefixes(&node, allowed_prefixes, false, true, true) {
            Ok(f) => f,
            Err(e) if bc::is_retryable_device_error(&e) => {
                bc::error(format_args!(
                    "usb: device {safe_node} unavailable/busy: {e}"
                ));
                return bc::code::RETRY;
            }
            Err(e) => {
                bc::error(format_args!("usb: cannot open {safe_node}: {e}"));
                return bc::code::FAILED;
            }
        };
    stream_inv_to_writer(inv, &mut dev)
}

fn main() {
    bc::run(
        || {
            discover_to(
                &mut io::stdout().lock(),
                Path::new("/dev/usb"),
                Path::new("/dev"),
                Path::new("/sys/class/usbmisc"),
                Path::new("/sys/class/usb"),
            )
        },
        |inv| {
            let devs = enumerate_in(
                Path::new("/dev/usb"),
                Path::new("/dev"),
                Path::new("/sys/class/usbmisc"),
                Path::new("/sys/class/usb"),
            );
            print_with(&inv, &devs, ALLOWED_USB_PREFIXES)
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    struct FailIo;
    impl Read for FailIo {
        fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::other("read fail"))
        }
    }
    impl Write for FailIo {
        fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "unplugged"))
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn id_field_exact_key_and_enumeration() {
        let id = "MFG_EXTRA:Wrong;MFG:HP;MDL:LaserJet Pro;SER:CN12345;";
        assert_eq!(id_field(id, "MFG"), Some("HP"));
        assert_eq!(id_field(id, "MDL"), Some("LaserJet Pro"));
        assert_eq!(id_field(id, "SER"), Some("CN12345"));
        assert_eq!(id_field(id, "CMD"), None);

        assert!(is_usb_lp_name("lp0", true));
        assert!(!is_usb_lp_name("lp", true));
        assert!(is_usb_lp_name("usblp1", false));
        assert!(!is_usb_lp_name("lp0", false));

        let base = std::env::temp_dir().join(format!("pw-usb-{}", std::process::id()));
        let dev_usb = base.join("dev_usb");
        let dev = base.join("dev");
        let usbmisc = base.join("usbmisc");
        let usb_cls = base.join("usb_cls");
        std::fs::create_dir_all(&dev_usb).unwrap();
        std::fs::create_dir_all(&dev).unwrap();
        std::fs::create_dir_all(usbmisc.join("lp0/device")).unwrap();
        std::fs::create_dir_all(usb_cls.join("usblp1/device")).unwrap();

        std::fs::write(dev_usb.join("lp0"), b"").unwrap();
        std::fs::write(dev_usb.join("ignored"), b"").unwrap();
        std::fs::write(dev.join("usblp1"), b"").unwrap();
        std::fs::write(
            usbmisc.join("lp0/device/ieee1284_id"),
            "MFG:HP;MDL:OfficeJet 9010;SER:SN001;\n",
        )
        .unwrap();
        std::fs::write(
            usb_cls.join("usblp1/device/ieee1284_id"),
            "MANUFACTURER:Brother;MODEL:HL-L2350DW;\n",
        )
        .unwrap();

        let devs = enumerate_in(&dev_usb, &dev, &usbmisc, &usb_cls);
        assert_eq!(devs.len(), 2);
        assert_eq!(devs[0].uri, "usb://HP/OfficeJet%209010?serial=SN001");
        assert_eq!(devs[1].uri, "usb://Brother/HL-L2350DW");

        // Resolve by make/model/serial (including mixed-case scheme, BUG-123) and direct path.
        assert_eq!(
            resolve_node("Usb://HP/OfficeJet%209010?serial=SN001", &devs),
            ResolveOutcome::Found(devs[0].node.clone())
        );
        assert_eq!(
            resolve_node("usb://HP/OfficeJet%209010?serial=WRONG", &devs),
            ResolveOutcome::NotAttached
        );
        assert_eq!(
            resolve_node("usb://Brother/HL-L2350DW", &devs),
            ResolveOutcome::Found(devs[1].node.clone())
        );
        assert_eq!(
            resolve_node("usb:///dev/usb/lp0", &devs),
            ResolveOutcome::Found("/dev/usb/lp0".into())
        );
        // Reject traversal, control-char injection (LEG-03), & non-usb schemes.
        assert_eq!(
            resolve_node("usb:///dev/usb/../../etc/passwd", &devs),
            ResolveOutcome::InvalidUri
        );
        assert_eq!(
            resolve_node("usb:///dev/usb/lp0%0aERROR:%20forged", &devs),
            ResolveOutcome::InvalidUri
        );
        assert_eq!(
            resolve_node("usb:///dev/usb/lp0%0d%0a", &devs),
            ResolveOutcome::InvalidUri
        );
        assert_eq!(
            resolve_node("ipp://host/p", &devs),
            ResolveOutcome::InvalidUri
        );
        assert_eq!(resolve_node("usb://", &devs), ResolveOutcome::InvalidUri);

        let mut out = Vec::new();
        assert_eq!(
            discover_to(&mut out, &dev_usb, &dev, &usbmisc, &usb_cls),
            bc::code::OK
        );
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("usb://HP/OfficeJet%209010?serial=SN001"));
        assert!(text.contains("usb://Brother/HL-L2350DW"));

        assert_eq!(
            resolve_node("usb://Brother/WrongModel", &devs),
            ResolveOutcome::NotAttached
        );
        assert_eq!(
            enumerate_in(
                &base.join("missing1"),
                &base.join("missing2"),
                &usbmisc,
                &usb_cls
            ),
            Vec::<UsbDev>::new()
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn print_validates_char_device_prefix_and_streams() {
        let base = std::env::temp_dir().join(format!("pw-usb-p-{}", std::process::id()));
        std::fs::create_dir_all(&base).unwrap();
        let doc = base.join("job.pcl");
        std::fs::write(&doc, b"usb payload").unwrap();
        let reg = base.join("fake_lp0");
        std::fs::write(&reg, b"").unwrap();

        let inv_null = bc::Invocation {
            job_id: 1,
            user: "u".into(),
            title: "t".into(),
            copies: 1,
            options: String::new(),
            file: Some(doc.to_string_lossy().into_owned()),
            device_uri: "usb:///dev/null".into(),
        };
        // Rejected by strict ALLOWED_USB_PREFIXES (/dev/null is not /dev/usb/lp* or /dev/usblp*).
        assert_eq!(
            print_with(&inv_null, &[], ALLOWED_USB_PREFIXES),
            bc::code::FAILED
        );
        // Succeeds when /dev/ prefix is explicitly permitted (tests full open + stream path).
        assert_eq!(print_with(&inv_null, &[], &["/dev/"]), bc::code::OK);

        // Missing USB device returns RETRY (printer unplugged).
        let mut inv_missing = inv_null.clone();
        inv_missing.device_uri = "usb:///dev/usb/lp9999".into();
        assert_eq!(
            print_with(&inv_missing, &[], ALLOWED_USB_PREFIXES),
            bc::code::RETRY
        );

        // Regular file outside /dev rejected.
        let mut inv_reg = inv_null.clone();
        inv_reg.device_uri = format!("usb://{}", reg.display());
        assert_eq!(
            print_with(&inv_reg, &[], ALLOWED_USB_PREFIXES),
            bc::code::FAILED
        );

        // BUG-101: valid-but-absent logical USB printer returns RETRY (temporarily unplugged),
        // while syntactically invalid URI still returns FAILED!
        let mut inv_unplugged = inv_null.clone();
        inv_unplugged.device_uri = "usb://HP/LaserJet%20Pro?serial=SN99".into();
        assert_eq!(
            print_with(&inv_unplugged, &[], ALLOWED_USB_PREFIXES),
            bc::code::RETRY
        );
        let mut inv_invalid = inv_null.clone();
        inv_invalid.device_uri = "ipp://host/p".into();
        assert_eq!(
            print_with(&inv_invalid, &[], ALLOWED_USB_PREFIXES),
            bc::code::FAILED
        );

        // BUG-101: honors `inv.copies` in 6-arg mode!
        let mut inv_multi = inv_null.clone();
        inv_multi.copies = 3;
        let mut multi_out = Vec::new();
        assert_eq!(
            stream_inv_to_writer(&inv_multi, &mut multi_out),
            bc::code::OK
        );
        assert_eq!(multi_out, b"usb payloadusb payloadusb payload");

        // Missing document file returns FAILED.
        let mut inv_nodoc = inv_null;
        inv_nodoc.file = Some(base.join("missing").to_string_lossy().into_owned());
        assert_eq!(print_with(&inv_nodoc, &[], &["/dev/"]), bc::code::FAILED);

        // Write error -> RETRY, read error -> FAILED.
        let mut src = Cursor::new(b"abc".to_vec());
        assert_eq!(stream_to_writer(&mut src, &mut FailIo), bc::code::RETRY);
        let mut sink = Vec::new();
        assert_eq!(stream_to_writer(&mut FailIo, &mut sink), bc::code::FAILED);
        let _ = FailIo.flush();

        let _ = std::fs::remove_dir_all(&base);
    }
}
