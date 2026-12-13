//! `serial` backend — RS-232 printers (`backend/serial.c`).
//!
//! `serial:///dev/ttySN[?baud=9600+parity=none+flow=none+bits=8]` opens the
//! canonical `/dev/` character device with `O_NOFOLLOW | O_NOCTTY`, applies
//! the termios line settings (`+` separator per CUPS spec, also tolerating
//! `&`), wires `dtrdsr` flow control handling, streams the document, drains
//! output, and restores saved termios settings.

use backend_common as bc;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::io::AsRawFd;
use std::path::Path;
use std::time::{Duration, Instant};

const DSR_WAIT_TIMEOUT: Duration = Duration::from_secs(30);
const DSR_POLL_INTERVAL: Duration = Duration::from_millis(50);

/// Strict `/dev` serial device allowlist (LEG-05): refuses dangerous char
/// devices such as `/dev/mem`, `/dev/kmsg`, `/dev/port`, `/dev/full`, `/dev/null`.
const ALLOWED_SERIAL_PREFIXES: &[&str] =
    &["/dev/ttyS", "/dev/ttyUSB", "/dev/ttyACM", "/dev/ttyAMA"];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum FlowControl {
    #[default]
    None,
    Soft,
    Hard,
    DtrDsr,
}

impl FlowControl {
    fn as_termios_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Soft => "soft",
            Self::Hard => "hard",
            Self::DtrDsr => "dtrdsr",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct SerialSettings {
    baud: Option<u32>,
    parity: Option<String>,
    bits: Option<String>,
    stop: Option<String>,
    flow: FlowControl,
}

/// Parse `(path, params)` from `serial:///dev/ttySN?baud=9600+parity=none`
/// or standard single-slash `serial:/dev/ttySN?baud=9600+bits=8`.
/// Accepts `+` (CUPS spec) as well as `&` as option separators.
fn parse_uri(uri: &str) -> Option<(String, Vec<(String, String)>)> {
    let (scheme, rest) = uri.split_once(':')?;
    if !scheme.eq_ignore_ascii_case("serial") {
        return None;
    }
    let body = rest.strip_prefix("//").unwrap_or(rest);
    let (path_raw, query) = body.split_once('?').map_or((body, ""), |(p, q)| (p, q));
    if !path_raw.starts_with('/') {
        return None;
    }
    let decoded = bc::percent_decode(path_raw);
    if decoded.chars().any(char::is_control) {
        return None;
    }
    let params = query
        .split(['+', '&'])
        .filter_map(|kv| kv.split_once('='))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_ascii_lowercase()))
        .collect();
    Some((decoded, params))
}

/// Validate parsed serial URI parameters into [`SerialSettings`].
fn validate_settings(params: &[(String, String)]) -> Result<SerialSettings, String> {
    let mut cfg = SerialSettings::default();
    for (k, v) in params {
        match k.as_str() {
            "baud" => {
                let b: u32 = v.parse().map_err(|_| format!("bad baud {v}"))?;
                if sys::Termios::baud(b).is_none() {
                    return Err(format!("unsupported baud {v}"));
                }
                cfg.baud = Some(b);
            }
            "parity" => match v.as_str() {
                "none" | "odd" | "even" | "space" | "mark" => cfg.parity = Some(v.clone()),
                _ => return Err(format!("bad parity {v}")),
            },
            "bits" => match v.as_str() {
                "5" | "6" | "7" | "8" => cfg.bits = Some(v.clone()),
                _ => return Err(format!("bad bits {v}")),
            },
            "stop" => match v.as_str() {
                "1" | "2" => cfg.stop = Some(v.clone()),
                _ => return Err(format!("bad stop {v}")),
            },
            "flow" => {
                cfg.flow = match v.as_str() {
                    "none" => FlowControl::None,
                    "soft" | "xon" => FlowControl::Soft,
                    "hard" | "rtscts" => FlowControl::Hard,
                    "dtrdsr" => FlowControl::DtrDsr,
                    _ => return Err(format!("bad flow {v}")),
                };
            }
            _ => {}
        }
    }
    Ok(cfg)
}

fn configure_termios(tio: &mut sys::Termios, cfg: &SerialSettings) -> Result<(), String> {
    // Configure raw binary mode + `CLOCAL | CREAD` first so `OPOST`/`ONLCR`/
    // `ICANON`/`ECHO` never corrupt binary print streams (BUG-43).
    tio.set_raw();
    if let Some(baud) = cfg.baud {
        let speed = sys::Termios::baud(baud).ok_or_else(|| format!("unsupported baud {baud}"))?;
        tio.try_set_baud(speed)
            .map_err(|e| format!("failed to set baud {baud}: {e}"))?;
    }
    if let Some(parity) = &cfg.parity {
        tio.set_parity(parity);
    }
    if let Some(bits) = &cfg.bits {
        tio.set_bits(bits);
    }
    if let Some(stop) = &cfg.stop {
        tio.set_stop_bits(stop);
    }
    tio.set_flow(cfg.flow.as_termios_str());
    if cfg.flow == FlowControl::DtrDsr {
        bc::debug(format_args!(
            "serial: DTR/DSR flow control enabled (DSR polling + paced draining active)"
        ));
    }
    Ok(())
}

fn apply_params(fd: i32, cfg: &SerialSettings) -> Result<(), String> {
    let mut tio = sys::Termios::get(fd).ok_or("tcgetattr failed")?;
    configure_termios(&mut tio, cfg)?;
    if !tio.set(fd) {
        return Err("tcsetattr failed".into());
    }
    Ok(())
}

/// Poll DSR (`TIOCM_DSR`) until ready (`Some(true)`), unsupported (`None`), or
/// `timeout` expires (`Some(false)` throughout -> returns `false`).
fn wait_for_dsr(
    mut probe: impl FnMut() -> Option<bool>,
    timeout: Duration,
    poll_interval: Duration,
) -> bool {
    let deadline = Instant::now().checked_add(timeout);
    loop {
        match probe() {
            Some(true) | None => return true,
            Some(false) => {
                if deadline.is_none_or(|d| Instant::now() >= d) {
                    return false;
                }
                if !poll_interval.is_zero() {
                    std::thread::sleep(poll_interval);
                }
            }
        }
    }
}

/// Stream document bytes to the serial port; when `FlowControl::DtrDsr` is
/// active, poll DSR readiness before each chunk and drain between chunks so
/// hardware buffers do not overrun.
fn stream_serial_with_dsr(
    doc: &mut impl Read,
    dev: &mut impl Write,
    flow: FlowControl,
    mut wait_dsr: impl FnMut() -> bool,
    mut on_drain: impl FnMut(),
) -> i32 {
    let chunk_cap = if flow == FlowControl::DtrDsr {
        512
    } else {
        8192
    };
    let mut buf = vec![0u8; chunk_cap];
    loop {
        match doc.read(&mut buf) {
            Ok(0) => return bc::code::OK,
            Ok(n) => {
                if flow == FlowControl::DtrDsr && !wait_dsr() {
                    bc::error(format_args!("serial: printer DSR not ready (timeout)"));
                    return bc::code::RETRY;
                }
                if let Err(e) = dev.write_all(&buf[..n]) {
                    bc::error(format_args!("serial: write failed: {e}"));
                    return bc::code::RETRY;
                }
                if flow == FlowControl::DtrDsr {
                    on_drain();
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => {
                bc::error(format_args!("serial: read failed: {e}"));
                return bc::code::FAILED;
            }
        }
    }
}

#[cfg(test)]
fn stream_serial(
    doc: &mut impl Read,
    dev: &mut impl Write,
    flow: FlowControl,
    on_drain: impl FnMut(),
) -> i32 {
    stream_serial_with_dsr(doc, dev, flow, || true, on_drain)
}

fn discover_to_with(out: &mut impl Write, dev_dir: &Path, can_open: impl Fn(&str) -> bool) -> i32 {
    let Ok(rd) = std::fs::read_dir(dev_dir) else {
        return bc::code::OK;
    };
    let mut names: Vec<String> = rd
        .flatten()
        .filter_map(|e| {
            let n = e.file_name().to_string_lossy().into_owned();
            (n.starts_with("ttyS")
                || n.starts_with("ttyUSB")
                || n.starts_with("ttyACM")
                || n.starts_with("ttyAMA"))
            .then_some(n)
        })
        .collect();
    names.sort();
    for n in names {
        let node = dev_dir.join(&n);
        let node_str = node.to_string_lossy().into_owned();
        if can_open(&node_str) {
            let _ = bc::report_to(
                out,
                "direct",
                &format!("serial://{node_str}?baud=9600"),
                "Unknown",
                &format!("Serial Port ({node_str})"),
                Some(""),
            );
        }
    }
    bc::code::OK
}

fn discover_to(out: &mut impl Write, dev_dir: &Path) -> i32 {
    discover_to_with(out, dev_dir, |p| {
        bc::open_char_device_nonblock_with_prefixes(p, ALLOWED_SERIAL_PREFIXES, true, true, true)
            .is_ok()
    })
}

fn transfer_on_device_with_stdin(
    inv: &bc::Invocation,
    dev: &mut impl Write,
    settings: &SerialSettings,
    saved: Option<sys::Termios>,
    fd: i32,
    stdin: &mut impl Read,
) -> i32 {
    let mut wait_dsr = || {
        wait_for_dsr(
            || sys::Termios::is_dsr_ready(fd),
            DSR_WAIT_TIMEOUT,
            DSR_POLL_INTERVAL,
        )
    };
    let mut on_drain = || {
        let _ = sys::Termios::try_drain(fd);
    };

    let rc = if let Some(doc_path) = &inv.file {
        let mut file = match File::open(doc_path) {
            Ok(f) => f,
            Err(e) => {
                bc::error(format_args!("serial: open document: {e}"));
                if let Some(s) = saved {
                    let _ = s.set(fd);
                }
                return bc::code::FAILED;
            }
        };
        let copies = inv.copies.max(1);
        let mut status = bc::code::OK;
        for copy_idx in 0..copies {
            if copy_idx > 0 {
                if let Err(e) = file.seek(SeekFrom::Start(0)) {
                    bc::error(format_args!("serial: rewind document for copy: {e}"));
                    status = bc::code::FAILED;
                    break;
                }
            }
            status =
                stream_serial_with_dsr(&mut file, dev, settings.flow, &mut wait_dsr, &mut on_drain);
            if status != bc::code::OK {
                break;
            }
        }
        status
    } else {
        stream_serial_with_dsr(stdin, dev, settings.flow, &mut wait_dsr, &mut on_drain)
    };
    let _ = sys::Termios::try_drain(fd);
    if let Some(saved) = saved {
        let _ = saved.set(fd);
    }
    rc
}

fn transfer_on_device(
    inv: &bc::Invocation,
    dev: &mut impl Write,
    settings: &SerialSettings,
    saved: Option<sys::Termios>,
    fd: i32,
) -> i32 {
    let mut stdin = io::stdin();
    transfer_on_device_with_stdin(inv, dev, settings, saved, fd, &mut stdin)
}

fn print_job(inv: &bc::Invocation) -> i32 {
    print_job_with_prefixes(inv, ALLOWED_SERIAL_PREFIXES)
}

fn print_job_with_prefixes(inv: &bc::Invocation, allowed_prefixes: &[&str]) -> i32 {
    let redacted = bc::redact_uri(&inv.device_uri);
    let Some((path, raw_params)) = parse_uri(&inv.device_uri) else {
        bc::error(format_args!("serial: bad device-uri {redacted}"));
        return bc::code::FAILED;
    };
    let settings = match validate_settings(&raw_params) {
        Ok(s) => s,
        Err(e) => {
            bc::error(format_args!("serial: {e}"));
            return bc::code::FAILED;
        }
    };
    let safe_path = bc::sanitize_field(&path);
    // Open with `O_NONBLOCK | O_NOCTTY | O_NOFOLLOW` so RS-232 ports lacking DCD
    // never hang `open(2)`; clear `O_NONBLOCK` only after `apply_params` sets `CLOCAL`.
    let mut dev = match bc::open_char_device_nonblock_with_prefixes(
        &path,
        allowed_prefixes,
        true,
        true,
        true,
    ) {
        Ok(f) => f,
        Err(e) if bc::is_retryable_device_error(&e) => {
            bc::error(format_args!(
                "serial: device {safe_path} unavailable/busy: {e}"
            ));
            return bc::code::RETRY;
        }
        Err(e) => {
            bc::error(format_args!("serial: cannot open {safe_path}: {e}"));
            return bc::code::FAILED;
        }
    };
    let fd = dev.as_raw_fd();
    let saved = sys::Termios::get(fd);
    if let Err(e) = apply_params(fd, &settings) {
        bc::error(format_args!("serial: {e}"));
        return bc::code::FAILED;
    }
    if let Err(e) = sys::clear_nonblock(&dev) {
        bc::error(format_args!(
            "serial: cannot clear O_NONBLOCK on {safe_path}: {e}"
        ));
        if let Some(s) = saved {
            let _ = s.set(fd);
        }
        return bc::code::FAILED;
    }
    transfer_on_device(inv, &mut dev, &settings, saved, fd)
}

fn main() {
    bc::run(
        || discover_to(&mut io::stdout().lock(), Path::new("/dev")),
        |inv| print_job(&inv),
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use std::sync::Mutex;

    /// Serializes `/dev/ptmx` opens across parallel test threads (macOS `devfs`
    /// can transiently return `ENOENT` on concurrent `/dev/ptmx` clones).
    static PTMX_LOCK: Mutex<()> = Mutex::new(());

    struct FailIo;
    impl Read for FailIo {
        fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::other("read fail"))
        }
    }
    impl Write for FailIo {
        fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "disconnected"))
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn parse_uri_supports_plus_and_ampersand_and_dtrdsr() {
        let (path, params) =
            parse_uri("serial:///dev/ttyS0?baud=115200+parity=even+bits=7+flow=dtrdsr").unwrap();
        assert_eq!(path, "/dev/ttyS0");
        let s = validate_settings(&params).unwrap();
        assert_eq!(s.baud, Some(115_200));
        assert_eq!(s.parity.as_deref(), Some("even"));
        assert_eq!(s.bits.as_deref(), Some("7"));
        assert_eq!(s.flow, FlowControl::DtrDsr);
        assert_eq!(s.flow.as_termios_str(), "dtrdsr");

        // Tolerates `&` separator as well as mixed `+` and `&`.
        let (_, p2) = parse_uri("serial:///dev/ttyUSB0?baud=9600&flow=soft+unknown=1").unwrap();
        let s2 = validate_settings(&p2).unwrap();
        assert_eq!(s2.baud, Some(9600));
        assert_eq!(s2.flow, FlowControl::Soft);
        assert_eq!(s2.flow.as_termios_str(), "soft");

        let (_, p3) = parse_uri("serial:///dev/ttyS1?flow=rtscts+parity=odd+bits=8").unwrap();
        let s3 = validate_settings(&p3).unwrap();
        assert_eq!(s3.flow, FlowControl::Hard);
        assert_eq!(s3.flow.as_termios_str(), "hard");

        let (_, p4) = parse_uri("serial:///dev/ttyS1?flow=none").unwrap();
        assert_eq!(validate_settings(&p4).unwrap().flow, FlowControl::None);
        assert_eq!(FlowControl::None.as_termios_str(), "none");

        // Standard single-slash `serial:/dev/ttyS0?baud=9600+bits=8` also works.
        let (p_single, params_single) = parse_uri("serial:/dev/ttyS0?baud=9600+bits=8").unwrap();
        assert_eq!(p_single, "/dev/ttyS0");
        assert_eq!(validate_settings(&params_single).unwrap().baud, Some(9600));

        assert!(parse_uri("usb:///dev/ttyS0").is_none());
        assert!(parse_uri("serial://").is_none());
        assert!(parse_uri("serial:relative").is_none());
        // LEG-03: control chars in percent-decoded path rejected.
        assert!(parse_uri("serial:///dev/ttyS0%0aERROR:%20forged").is_none());
        assert!(parse_uri("serial:///dev/ttyS0%0d%0a").is_none());

        // Invalid params rejected.
        for bad in [
            vec![("baud".into(), "abc".into())],
            vec![("baud".into(), "12345".into())],
            vec![("parity".into(), "bogus".into())],
            vec![("bits".into(), "9".into())],
            vec![("flow".into(), "bogus".into())],
        ] {
            assert!(validate_settings(&bad).is_err());
        }
    }

    #[test]
    fn stream_serial_dtrdsr_drains_per_chunk_and_handles_errors() {
        let data = vec![b'A'; 1200];
        let mut src = Cursor::new(data.clone());
        let mut out = Vec::new();
        let mut drains = 0usize;
        let rc = stream_serial(&mut src, &mut out, FlowControl::DtrDsr, || drains += 1);
        assert_eq!(rc, bc::code::OK);
        assert_eq!(out, data);
        assert_eq!(drains, 3); // 512 + 512 + 176

        let mut src2 = Cursor::new(b"hello".to_vec());
        let mut out2 = Vec::new();
        let mut drains2 = 0usize;
        assert_eq!(
            stream_serial(&mut src2, &mut out2, FlowControl::None, || drains2 += 1),
            bc::code::OK
        );
        assert_eq!(drains2, 0);

        let mut src3 = Cursor::new(b"err".to_vec());
        assert_eq!(
            stream_serial(&mut src3, &mut FailIo, FlowControl::Hard, || {}),
            bc::code::RETRY
        );
        let mut sink = Vec::new();
        assert_eq!(
            stream_serial(&mut FailIo, &mut sink, FlowControl::None, || {}),
            bc::code::FAILED
        );
        let _ = FailIo.flush();
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn print_enforces_char_device_and_termios_via_ptmx() {
        let dir = std::env::temp_dir().join(format!("pw-ser-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let doc = dir.join("job.txt");
        std::fs::write(&doc, b"serial print").unwrap();
        let regular = dir.join("ttyS0");
        std::fs::write(&regular, b"").unwrap();

        // Non-/dev regular file rejected!
        let inv_reg = bc::Invocation {
            job_id: 1,
            user: "u".into(),
            title: "t".into(),
            copies: 1,
            options: String::new(),
            file: Some(doc.to_string_lossy().into_owned()),
            device_uri: format!("serial://{}?baud=9600", regular.display()),
        };
        assert_eq!(print_job(&inv_reg), bc::code::FAILED);

        // Bad URI and bad param rejected.
        let mut inv_bad = inv_reg.clone();
        inv_bad.device_uri = "ipp://host/p".into();
        assert_eq!(print_job(&inv_bad), bc::code::FAILED);
        let mut inv_bad_opt = inv_reg.clone();
        inv_bad_opt.device_uri = "serial:///dev/null?baud=999999".into();
        assert_eq!(print_job(&inv_bad_opt), bc::code::FAILED);

        // LEG-05: non-serial `/dev` char devices are rejected by ALLOWED_SERIAL_PREFIXES.
        for disallowed in [
            "serial:///dev/null?baud=9600+flow=dtrdsr",
            "serial:///dev/kmsg",
            "serial:///dev/mem",
            "serial:///dev/port",
            "serial:///dev/full",
            "serial:///dev/ptmx",
        ] {
            let mut inv_dis = inv_reg.clone();
            inv_dis.device_uri = disallowed.into();
            assert_eq!(
                print_job(&inv_dis),
                bc::code::FAILED,
                "must reject {disallowed}"
            );
        }

        // BUG-101: missing allowed serial device (e.g. unplugged USB-serial adapter) returns RETRY!
        let mut inv_unplugged = inv_reg.clone();
        inv_unplugged.device_uri = "serial:///dev/ttyUSB9999?baud=9600".into();
        assert_eq!(print_job(&inv_unplugged), bc::code::RETRY);

        // /dev/null opens as char device when explicitly permitted, fails tcgetattr cleanly.
        let mut inv_null = inv_reg.clone();
        inv_null.device_uri = "serial:///dev/null?baud=9600+flow=dtrdsr".into();
        assert_eq!(
            print_job_with_prefixes(&inv_null, &["/dev/null"]),
            bc::code::FAILED
        );

        // Exercise `/dev/ptmx` error handling (`tcgetattr` fails on macOS or missing doc on Linux).
        let ptmx_guard = PTMX_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut inv_ptmx_nf = inv_reg.clone();
        inv_ptmx_nf.device_uri = "serial:///dev/ptmx?baud=9600+flow=dtrdsr".into();
        inv_ptmx_nf.file = Some(dir.join("missing").to_string_lossy().into_owned());
        assert_eq!(
            print_job_with_prefixes(&inv_ptmx_nf, &["/dev/ptmx"]),
            bc::code::FAILED
        );
        drop(ptmx_guard);

        // BUG-43: discovery scans `ttyAMA` alongside `ttyS`, `ttyUSB`, `ttyACM`.
        std::fs::write(dir.join("ttyAMA0"), b"").unwrap();
        let mut out_mock = Vec::new();
        assert_eq!(
            discover_to_with(&mut out_mock, &dir, |_| true),
            bc::code::OK
        );
        let disc_txt = String::from_utf8(out_mock).unwrap();
        assert!(disc_txt.contains("ttyS0"));
        assert!(disc_txt.contains("ttyAMA0"));
        let mut out = Vec::new();
        assert_eq!(discover_to(&mut out, &dir), bc::code::OK);
        assert_eq!(out, [] as [u8; 0]);
        assert_eq!(discover_to(&mut out, &dir.join("missing")), bc::code::OK);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bug43_dsr_polling_and_stop_bits() {
        // `stop=1`/`stop=2` accepted, invalid stop rejected.
        let (_, p_stop) = parse_uri("serial:/dev/ttyS0?baud=9600+stop=2+flow=dtrdsr").unwrap();
        assert_eq!(
            validate_settings(&p_stop).unwrap().stop.as_deref(),
            Some("2")
        );
        assert!(validate_settings(&[("stop".into(), "3".into())]).is_err());

        // `wait_for_dsr`: immediate true, unsupported (`None`), delayed true, timeout false.
        assert!(wait_for_dsr(
            || Some(true),
            Duration::from_millis(50),
            Duration::from_millis(1)
        ));
        assert!(wait_for_dsr(
            || None,
            Duration::from_millis(50),
            Duration::from_millis(1)
        ));
        let mut polls = 0usize;
        assert!(wait_for_dsr(
            || {
                polls += 1;
                Some(polls >= 3)
            },
            Duration::from_millis(200),
            Duration::from_millis(1),
        ));
        assert_eq!(polls, 3);
        assert!(!wait_for_dsr(
            || Some(false),
            Duration::from_millis(10),
            Duration::from_millis(2),
        ));

        // `stream_serial_with_dsr` returns RETRY when DSR stays unasserted.
        let mut src = Cursor::new(b"binary\x0adata".to_vec());
        let mut out = Vec::new();
        assert_eq!(
            stream_serial_with_dsr(&mut src, &mut out, FlowControl::DtrDsr, || false, || {}),
            bc::code::RETRY
        );
        assert_eq!(out, [] as [u8; 0]);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn pty_slave_end_to_end_termios_and_transfer() {
        struct EintrOnceReader {
            step: u8,
            data: &'static [u8],
        }
        impl Read for EintrOnceReader {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                match self.step {
                    0 => {
                        self.step = 1;
                        Err(io::Error::new(io::ErrorKind::Interrupted, "eintr"))
                    }
                    1 => {
                        self.step = 2;
                        let n = buf.len().min(self.data.len());
                        buf[..n].copy_from_slice(&self.data[..n]);
                        Ok(n)
                    }
                    _ => Ok(0),
                }
            }
        }

        // Extra URI/setting/DSR/EINTR edge cases.
        assert!(parse_uri("no-colon-uri").is_none());
        let (_, p_extra) =
            parse_uri("serial:///dev/ttyACM0?parity=space+bits=5+stop=1+flow=xon").unwrap();
        assert_eq!(validate_settings(&p_extra).unwrap().flow, FlowControl::Soft);
        let (_, p_mark) = parse_uri("serial:///dev/ttyUSB0?parity=mark+bits=6+flow=hard").unwrap();
        assert_eq!(validate_settings(&p_mark).unwrap().flow, FlowControl::Hard);
        assert!(!wait_for_dsr(
            || Some(false),
            Duration::ZERO,
            Duration::ZERO
        ));
        let mut eintr_r = EintrOnceReader {
            step: 0,
            data: b"eintr-ok",
        };
        let mut eintr_out = Vec::new();
        assert_eq!(
            stream_serial_with_dsr(
                &mut eintr_r,
                &mut eintr_out,
                FlowControl::None,
                || true,
                || {}
            ),
            bc::code::OK
        );
        assert_eq!(eintr_out, b"eintr-ok");

        let tmp = sys::TempDir::new("pw-ser-pty-").unwrap();
        let dir = tmp.path();
        let doc = dir.join("job.txt");
        std::fs::write(&doc, b"serial print").unwrap();

        // Discovery also includes ttyUSB* and ttyACM*.
        std::fs::write(dir.join("ttyUSB0"), b"").unwrap();
        std::fs::write(dir.join("ttyACM0"), b"").unwrap();
        let mut disc_out = Vec::new();
        assert_eq!(discover_to_with(&mut disc_out, dir, |_| true), bc::code::OK);
        let disc_str = String::from_utf8(disc_out).unwrap();
        assert!(disc_str.contains("ttyUSB0"));
        assert!(disc_str.contains("ttyACM0"));

        let ptmx_guard = PTMX_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (mut master, slave, slave_path) = sys::open_pty_pair().expect("open_pty_pair");
        drop(ptmx_guard);
        let fd = slave.as_raw_fd();
        let saved = sys::Termios::get(fd).expect("tcgetattr on PTY slave");

        let s = SerialSettings {
            baud: Some(9600),
            parity: Some("even".into()),
            bits: Some("8".into()),
            stop: Some("2".into()),
            flow: FlowControl::DtrDsr,
        };
        assert_eq!(s.clone(), s);
        assert!(format!("{s:?}").contains("DtrDsr"));
        let mut tio = saved.clone();
        configure_termios(&mut tio, &s).unwrap();
        apply_params(fd, &s).expect("apply_params on PTY slave");

        // Unsupported baud returns error from configure_termios & apply_params; invalid fd fails.
        let s_bad = SerialSettings {
            baud: Some(999_999),
            parity: None,
            bits: None,
            stop: None,
            flow: FlowControl::None,
        };
        assert!(configure_termios(&mut tio, &s_bad).is_err());
        assert!(apply_params(fd, &s_bad).is_err());
        assert!(apply_params(-1, &s).is_err());

        // No baud/parity/bits with stop=1 succeeds.
        let s_nobaud = SerialSettings {
            baud: None,
            parity: None,
            bits: None,
            stop: Some("1".into()),
            flow: FlowControl::None,
        };
        configure_termios(&mut tio, &s_nobaud).unwrap();

        let inv_reg = bc::Invocation {
            job_id: 1,
            user: "u".into(),
            title: "t".into(),
            copies: 1,
            options: String::new(),
            file: Some(doc.to_string_lossy().into_owned()),
            device_uri: format!("serial://{}?baud=9600+flow=dtrdsr", slave_path.display()),
        };

        // Transfer + drain + restore (single copy, multi-copy, saved=None, missing doc, write error).
        let mut out_dev = Vec::new();
        assert_eq!(
            transfer_on_device(&inv_reg, &mut out_dev, &s, Some(saved.clone()), fd),
            bc::code::OK
        );
        assert_eq!(out_dev, b"serial print");

        let mut inv_multi = inv_reg.clone();
        inv_multi.copies = 3;
        let mut out_multi = Vec::new();
        assert_eq!(
            transfer_on_device(&inv_multi, &mut out_multi, &s, Some(saved.clone()), fd),
            bc::code::OK
        );
        assert_eq!(out_multi, b"serial printserial printserial print");

        let mut out_plain = Vec::new();
        assert_eq!(
            transfer_on_device(&inv_reg, &mut out_plain, &s, None, fd),
            bc::code::OK
        );
        assert_eq!(out_plain, b"serial print");

        assert_eq!(
            transfer_on_device(&inv_reg, &mut FailIo, &s, Some(saved.clone()), fd),
            bc::code::RETRY
        );

        let mut inv_nf = inv_reg.clone();
        inv_nf.file = Some(dir.join("missing").to_string_lossy().into_owned());
        assert_eq!(
            transfer_on_device(&inv_nf, &mut out_dev, &s, Some(saved.clone()), fd),
            bc::code::FAILED
        );
        assert_eq!(
            transfer_on_device(&inv_nf, &mut out_plain, &s, None, fd),
            bc::code::FAILED
        );

        // Non-seekable FIFO with `copies > 1` hits rewind failure in `transfer_on_device`.
        let fifo = dir.join("doc.fifo");
        assert!(std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success());
        let fifo_w = fifo.clone();
        let writer = std::thread::spawn(move || {
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .open(&fifo_w)
                .unwrap();
            let _ = f.write_all(b"fifo-serial");
        });
        let mut inv_fifo = inv_reg.clone();
        inv_fifo.copies = 2;
        inv_fifo.file = Some(fifo.to_string_lossy().into_owned());
        let mut sink = Vec::new();
        assert_eq!(
            transfer_on_device(&inv_fifo, &mut sink, &s, Some(saved.clone()), fd),
            bc::code::FAILED
        );
        writer.join().unwrap();

        // 5-arg stdin streaming mode (`inv.file == None`) via `transfer_on_device_with_stdin`.
        let mut inv_stdin = inv_reg.clone();
        inv_stdin.file = None;
        let mut out_stdin = Vec::new();
        assert_eq!(
            transfer_on_device_with_stdin(
                &inv_stdin,
                &mut out_stdin,
                &s,
                Some(saved.clone()),
                fd,
                &mut Cursor::new(b"stdin-serial".to_vec()),
            ),
            bc::code::OK
        );
        assert_eq!(out_stdin, b"stdin-serial");

        // End-to-end `print_job_with_prefixes` through the real PTY slave device!
        let reader = std::thread::spawn(move || {
            let mut buf = [0u8; 12];
            master.read_exact(&mut buf).unwrap();
            buf
        });
        assert_eq!(
            print_job_with_prefixes(&inv_reg, &["/dev/pts/", "/dev/ttys"]),
            bc::code::OK
        );
        assert_eq!(&reader.join().unwrap(), b"serial print");
    }
}
