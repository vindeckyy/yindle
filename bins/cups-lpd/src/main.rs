//! `cups-lpd` — hardened RFC 1179 LPD mini-server forwarding to local `cupsd`
//! over IPP (`scheduler/cups-lpd.c`).
//!
//! Hardening & protocol completeness:
//!  * Streams incoming data files directly to a bounded temporary spool file
//!    (`0600`, `O_EXCL | O_NOFOLLOW`) instead of allocating `vec![0u8; size]`.
//!  * Supports both control-before-data (`02` then `03`) and data-before-control
//!    (`03` then `02`) transfer orders, plus subcommand `01` abort.
//!  * Parses RFC 1179 control-file metadata (`H`, `P`, `J`, `N`, `l`/`f`/`o`)
//!    and forwards user, job title, format, copies, and originating host to IPP.
//!  * Strictly validates queue names and `IPP_PORT` against URI/HTTP header
//!    injection.
//!  * Implements real `03`/`04` queue state (`Get-Jobs`) and `05` remove jobs
//!    (`Cancel-Job`) forwarding over IPP with timeouts and bounded chunked
//!    HTTP response decoding.

use ipp_codec::{ops, tags, Attribute, Group, IppMessage, Text, Value};
use std::env;
use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

const DEFAULT_MAX_JOB_SIZE: u64 = 100 * 1024 * 1024; // 100 MiB
const MAX_CONTROL_SIZE: usize = 64 * 1024;
const MAX_DATA_FILES_PER_JOB: usize = 64;
const MAX_LINE_LEN: usize = 4096;
const MAX_HTTP_HEADER_BYTES: usize = 64 * 1024;
const MAX_HTTP_BODY_BYTES: usize = 4 * 1024 * 1024;
const MAX_INTERIM_RESPONSES: usize = 8;
const STREAM_BUF_SIZE: usize = 16 * 1024;

/// Runtime configuration (injectable for tests).
#[derive(Debug, Clone)]
struct Config {
    ipp_port: u16,
    max_job_size: u64,
    connect_timeout: Duration,
    io_timeout: Duration,
    spool_dir: PathBuf,
    /// Optional RAII private `0700` spool directory kept alive for this process (`BUG-102`).
    _private_spool_dir: Option<Arc<sys::TempDir>>,
    /// Remote RFC 1179 `0x05` job cancellation is disabled by default (`BUG-102`)
    /// and must be opted in via `--allow-remove-jobs` or `CUPS_LPD_ALLOW_REMOVE_JOBS=1`.
    allow_remove_jobs: bool,
}

impl Config {
    fn from_env_and_args(args: &[String]) -> Option<Self> {
        let ipp_port = parse_ipp_port(env::var("IPP_PORT").ok().as_deref())?;
        let max_job_size = env::var("CUPS_LPD_MAX_SIZE")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .filter(|&n| n > 0)
            .unwrap_or(DEFAULT_MAX_JOB_SIZE);
        let io_secs = env::var("CUPS_LPD_TIMEOUT")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .filter(|&n| n > 0)
            .unwrap_or(60);
        let allow_remove_jobs = args.iter().skip(1).any(|a| a == "--allow-remove-jobs")
            || env::var("CUPS_LPD_ALLOW_REMOVE_JOBS").is_ok_and(|v| {
                matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes")
            });

        let (spool_dir, private_spool_dir) = resolve_spool_dir();

        Some(Self {
            ipp_port,
            max_job_size,
            connect_timeout: Duration::from_secs(10),
            io_timeout: Duration::from_secs(io_secs),
            spool_dir,
            _private_spool_dir: private_spool_dir,
            allow_remove_jobs,
        })
    }

    #[cfg(test)]
    fn from_env() -> Option<Self> {
        Self::from_env_and_args(&[])
    }
}

/// Choose a private temporary spool directory (`CUPS_LPD_SPOOL_DIR`,
/// `$CUPS_REQUESTROOT/tmp`, or a fresh `0o700` `sys::TempDir`, `BUG-102`).
fn resolve_spool_dir() -> (PathBuf, Option<Arc<sys::TempDir>>) {
    if let Ok(explicit) = env::var("CUPS_LPD_SPOOL_DIR") {
        if !explicit.is_empty() {
            let p = PathBuf::from(explicit);
            if p.is_dir() {
                return (p, None);
            }
        }
    }
    if let Ok(req_root) = env::var("CUPS_REQUESTROOT") {
        if !req_root.is_empty() {
            let p = PathBuf::from(req_root).join("tmp");
            if p.is_dir() {
                return (p, None);
            }
        }
    }
    if let Ok(priv_dir) = sys::TempDir::new("cups-lpd-") {
        let p = priv_dir.path().to_path_buf();
        return (p, Some(Arc::new(priv_dir)));
    }
    (env::temp_dir(), None)
}

/// Strictly parse `IPP_PORT` (`1..=65535`); rejects header-injection payloads.
fn parse_ipp_port(val: Option<&str>) -> Option<u16> {
    let Some(raw) = val else {
        return Some(631);
    };
    let s = raw.trim();
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let port: u16 = s.parse().ok()?;
    (port > 0).then_some(port)
}

/// Validate a CUPS queue name against URI/path/header injection.
fn validate_queue(queue: &str) -> bool {
    !queue.is_empty()
        && queue.len() <= 127
        && !queue.starts_with('-')
        && queue != "."
        && queue != ".."
        && queue
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'+'))
}

/// Sanitize a single-line text field from LPD control files or commands.
fn sanitize_text(s: &str, max_len: usize) -> String {
    let mut out = String::with_capacity(s.len().min(max_len));
    for c in s.chars() {
        if c.is_control() {
            continue;
        }
        if out.len() + c.len_utf8() > max_len {
            break;
        }
        out.push(c);
    }
    out.trim().to_string()
}

/// Read into `buf`, retrying on `io::ErrorKind::Interrupted` (`EINTR`, `BUG-102`).
fn read_retry(reader: &mut impl Read, buf: &mut [u8]) -> io::Result<usize> {
    loop {
        match reader.read(buf) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            other => return other,
        }
    }
}

/// Format random bytes as lowercase hexadecimal.
fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    out
}

/// Unlinked temporary spool file (`0600`, CSPRNG name via `sys::fill_random`,
/// `O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC`, unlinked immediately after open
/// so disk space is always reclaimed even on `SIGTERM`/`SIGKILL`, `BUG-102`).
struct TempSpool {
    file: File,
    len: u64,
}

impl TempSpool {
    fn create(dir: &Path) -> io::Result<Self> {
        let mut rnd = [0u8; 16];
        for _ in 0..32 {
            sys::fill_random(&mut rnd)?;
            let name = format!("cups-lpd-{}.tmp", hex_encode(&rnd));
            let path = dir.join(name);
            let mut opts = OpenOptions::new();
            opts.read(true).write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
            }
            match opts.open(&path) {
                Ok(file) => {
                    // BUG-102: Unlink immediately after opening so no temp file can
                    // ever leak on signals/crashes or be accessed by path.
                    if let Err(err) = std::fs::remove_file(&path) {
                        drop(file);
                        return Err(err);
                    }
                    return Ok(Self { file, len: 0 });
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "cannot create unique temp spool file",
        ))
    }

    /// Stream exactly `size` bytes from `inp` into the temp file, retrying `EINTR` (`BUG-102`).
    fn fill_exact(&mut self, inp: &mut impl Read, size: u64) -> io::Result<()> {
        let mut remaining = size;
        let mut buf = [0u8; STREAM_BUF_SIZE];
        while remaining > 0 {
            let want = usize::try_from(remaining.min(buf.len() as u64)).unwrap_or(buf.len());
            let n = read_retry(inp, &mut buf[..want])?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated LPD data file",
                ));
            }
            self.file.write_all(&buf[..n])?;
            remaining -= n as u64;
        }
        self.file.flush()?;
        self.file.seek(SeekFrom::Start(0))?;
        self.len = size;
        Ok(())
    }
}

/// Parsed RFC 1179 control-file metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ControlMeta {
    host: Option<String>,
    user: Option<String>,
    title: Option<String>,
    filename: Option<String>,
    format: String,
    copies: i32,
}

impl Default for ControlMeta {
    fn default() -> Self {
        Self {
            host: None,
            user: None,
            title: None,
            filename: None,
            format: "application/octet-stream".to_string(),
            copies: 1,
        }
    }
}

/// Parse an RFC 1179 control file (`H`, `P`, `J`, `N`, `l`/`f`/`o`).
fn parse_control_file(text: &str) -> ControlMeta {
    let mut meta = ControlMeta::default();
    let mut print_cmds = 0i32;
    let mut saw_raw = false;
    let mut saw_ps = false;
    let mut saw_text = false;

    for raw in text.lines() {
        let line = raw.trim_end_matches('\r');
        let mut chars = line.chars();
        let Some(cmd) = chars.next() else {
            continue;
        };
        let val = sanitize_text(chars.as_str(), 255);
        match cmd {
            'H' if !val.is_empty() && meta.host.is_none() => meta.host = Some(val),
            'P' if !val.is_empty() && meta.user.is_none() => meta.user = Some(val),
            'J' if !val.is_empty() && meta.title.is_none() => meta.title = Some(val),
            'N' if !val.is_empty() && meta.filename.is_none() => meta.filename = Some(val),
            'l' => {
                saw_raw = true;
                print_cmds = print_cmds.saturating_add(1);
            }
            'o' => {
                saw_ps = true;
                print_cmds = print_cmds.saturating_add(1);
            }
            'f' | 'p' => {
                saw_text = true;
                print_cmds = print_cmds.saturating_add(1);
            }
            _ => {}
        }
    }
    if saw_raw {
        meta.format = "application/octet-stream".to_string();
    } else if saw_ps {
        meta.format = "application/postscript".to_string();
    } else if saw_text {
        meta.format = "text/plain".to_string();
    }
    if print_cmds > 1 {
        meta.copies = print_cmds.min(100);
    }
    meta
}

// ---------- Local IPP HTTP client ----------

fn ipp_call(
    cfg: &Config,
    resource: &str,
    msg: &IppMessage,
    data: Option<&mut TempSpool>,
) -> Option<IppMessage> {
    let ipp_bytes = ipp_codec::encode(msg).ok()?;
    let data_len = data.as_ref().map_or(0, |d| d.len);
    let total_len = (ipp_bytes.len() as u64).checked_add(data_len)?;

    let addr: SocketAddr = ([127, 0, 0, 1], cfg.ipp_port).into();
    let mut s = TcpStream::connect_timeout(&addr, cfg.connect_timeout).ok()?;
    let _ = s.set_read_timeout(Some(cfg.io_timeout));
    let _ = s.set_write_timeout(Some(cfg.io_timeout));

    let req = format!(
        "POST {resource} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: application/ipp\r\nContent-Length: {total_len}\r\nConnection: close\r\n\r\n",
        cfg.ipp_port
    );
    s.write_all(req.as_bytes()).ok()?;
    s.write_all(&ipp_bytes).ok()?;
    if let Some(spool) = data {
        spool.file.seek(SeekFrom::Start(0)).ok()?;
        let mut buf = [0u8; STREAM_BUF_SIZE];
        let mut remaining = spool.len;
        while remaining > 0 {
            let want = usize::try_from(remaining.min(buf.len() as u64)).unwrap_or(buf.len());
            let n = read_retry(&mut spool.file, &mut buf[..want]).ok()?;
            if n == 0 {
                return None;
            }
            s.write_all(&buf[..n]).ok()?;
            remaining -= n as u64;
        }
    }
    s.flush().ok()?;

    let body = read_http_response_body(&mut s)?;
    ipp_codec::decode(&body).ok().map(|(m, _)| m)
}

fn read_http_line(reader: &mut impl BufRead, budget: &mut usize) -> Option<String> {
    let mut line = Vec::new();
    loop {
        if *budget == 0 {
            return None;
        }
        // BUG-102: Retry `fill_buf` on `EINTR` instead of aborting.
        let avail = loop {
            match reader.fill_buf() {
                Ok(buf) => break buf,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => return None,
            }
        };
        if avail.is_empty() {
            return (!line.is_empty()).then(|| {
                String::from_utf8_lossy(&line)
                    .trim_end_matches(['\r', '\n'])
                    .to_string()
            });
        }
        let take = avail.len().min(*budget);
        if let Some(nl) = avail[..take].iter().position(|&b| b == b'\n') {
            line.extend_from_slice(&avail[..=nl]);
            reader.consume(nl + 1);
            *budget -= nl + 1;
            break;
        }
        line.extend_from_slice(&avail[..take]);
        reader.consume(take);
        *budget -= take;
    }
    Some(
        String::from_utf8_lossy(&line)
            .trim_end_matches(['\r', '\n'])
            .to_string(),
    )
}

fn read_http_response_body(stream: &mut impl Read) -> Option<Vec<u8>> {
    let mut reader = BufReader::new(stream);
    let mut budget = MAX_HTTP_HEADER_BYTES;
    // BUG-102: Skip bounded `1xx` interim responses (e.g. `100 Continue`).
    let mut interim_count = 0usize;
    let status = loop {
        let status_line = read_http_line(&mut reader, &mut budget)?;
        let code: u16 = status_line.split_whitespace().nth(1)?.parse().ok()?;
        if (100..200).contains(&code) {
            interim_count += 1;
            if interim_count > MAX_INTERIM_RESPONSES {
                return None;
            }
            loop {
                let hdr = read_http_line(&mut reader, &mut budget)?;
                if hdr.is_empty() {
                    break;
                }
            }
            continue;
        }
        break code;
    };
    if !(200..300).contains(&status) {
        return None;
    }
    let mut chunked = false;
    let mut content_len: Option<usize> = None;
    loop {
        let line = read_http_line(&mut reader, &mut budget)?;
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
            {
                chunked = true;
            } else if k.eq_ignore_ascii_case("content-length") {
                let n: usize = v.trim().parse().ok()?;
                if n > MAX_HTTP_BODY_BYTES {
                    return None;
                }
                content_len = Some(n);
            }
        }
    }
    if chunked {
        let mut out = Vec::new();
        let mut chunk_budget = MAX_HTTP_HEADER_BYTES;
        loop {
            let sz_line = read_http_line(&mut reader, &mut chunk_budget)?;
            let hex = sz_line.split(';').next()?.trim();
            let sz = usize::from_str_radix(hex, 16).ok()?;
            if sz == 0 {
                break;
            }
            if out.len().checked_add(sz)? > MAX_HTTP_BODY_BYTES {
                return None;
            }
            let start = out.len();
            out.resize(start + sz, 0);
            reader.read_exact(&mut out[start..]).ok()?;
            let mut crlf = [0u8; 2];
            reader.read_exact(&mut crlf).ok()?;
            if crlf != *b"\r\n" {
                return None;
            }
        }
        Some(out)
    } else if let Some(n) = content_len {
        let mut out = vec![0u8; n];
        reader.read_exact(&mut out).ok()?;
        Some(out)
    } else {
        let mut out = Vec::new();
        let mut buf = [0u8; 8192];
        loop {
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if out.len().checked_add(n)? > MAX_HTTP_BODY_BYTES {
                        return None;
                    }
                    out.extend_from_slice(&buf[..n]);
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => return None,
            }
        }
        Some(out)
    }
}

fn printer_uri(port: u16, queue: &str) -> String {
    format!("ipp://localhost:{port}/printers/{queue}")
}

fn op_group(port: u16, queue: &str) -> Group {
    let mut g = Group::new(tags::OPERATION);
    g.attributes.push(Attribute::new(
        "attributes-charset",
        tags::CHARSET,
        vec![Value::Charset(Text::from("utf-8"))],
    ));
    g.attributes.push(Attribute::new(
        "attributes-natural-language",
        tags::LANGUAGE,
        vec![Value::NaturalLanguage(Text::from("en"))],
    ));
    g.attributes.push(Attribute::new(
        "printer-uri",
        tags::URI,
        vec![Value::Uri(Text::from(printer_uri(port, queue)))],
    ));
    g
}

/// Read a bounded `\n`-terminated LPD command line, counting ALL consumed bytes
/// (including `\r`) against `MAX_LINE_LEN` (`BUG-45`).
fn read_line(inp: &mut impl Read) -> Option<String> {
    let mut line = Vec::new();
    let mut total_bytes = 0usize;
    let mut b = [0u8; 1];
    loop {
        inp.read_exact(&mut b).ok()?;
        if b[0] == b'\n' {
            break;
        }
        total_bytes += 1;
        if total_bytes > MAX_LINE_LEN {
            return None;
        }
        if b[0] != b'\r' {
            line.push(b[0]);
        }
    }
    Some(String::from_utf8_lossy(&line).into_owned())
}

fn send_ack(out: &mut impl Write, ok: bool) {
    let _ = out.write_all(&[u8::from(!ok)]);
    let _ = out.flush();
}

/// Read `<size> <name>` header from subcommand `0x02` or `0x03`.
fn parse_subfile_header(hdr: &str) -> Option<(u64, String)> {
    let (sz_str, name) = hdr.split_once(' ')?;
    let size: u64 = sz_str.trim().parse().ok()?;
    let name = name.trim();
    if name.is_empty() {
        return None;
    }
    Some((size, name.to_string()))
}

/// Consume the mandatory trailing LF after RFC 1179 §6.1 `0x01` Abort (`BUG-45`).
/// Returns `Ok(eof_after_cmd)` or `Err(())` if the line exceeds `MAX_LINE_LEN` or errors.
fn consume_abort_eol(inp: &mut impl Read) -> Result<bool, ()> {
    let mut consumed = 0usize;
    let mut b = [0u8; 1];
    loop {
        match inp.read_exact(&mut b) {
            Ok(()) => {
                if b[0] == b'\n' {
                    return Ok(false);
                }
                consumed += 1;
                if consumed > MAX_LINE_LEN {
                    return Err(());
                }
            }
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(true),
            Err(_) => return Err(()),
        }
    }
}

/// `02` — receive a printer job (supports control-before-data, data-before-control,
/// multi-file jobs in either order, and RFC 1179 `0x01 LF` abort, `BUG-45`).
#[allow(clippy::too_many_lines)]
fn receive_job(cfg: &Config, inp: &mut impl Read, out: &mut impl Write) {
    let Some(queue) = read_line(inp) else {
        send_ack(out, false);
        return;
    };
    if !validate_queue(&queue) {
        send_ack(out, false);
        return;
    }
    send_ack(out, true);

    let mut control: Option<ControlMeta> = None;
    let mut data_spools: Vec<TempSpool> = Vec::new();
    let mut total_spool_bytes: u64 = 0;

    loop {
        let mut sub = [0u8; 1];
        match inp.read_exact(&mut sub) {
            Ok(()) => {}
            Err(_) => break, // EOF
        }
        match sub[0] {
            0x01 => {
                // RFC 1179 §6.1 Abort job (`0x01 LF`): consume trailing `\n` (`BUG-45`).
                control = None;
                data_spools.clear();
                total_spool_bytes = 0;
                if let Ok(eof_after) = consume_abort_eol(inp) {
                    send_ack(out, true);
                    if eof_after {
                        break;
                    }
                } else {
                    send_ack(out, false);
                    return;
                }
            }
            0x02 => {
                // Receive control file
                let Some(hdr) = read_line(inp) else {
                    send_ack(out, false);
                    return;
                };
                let Some((size, _name)) = parse_subfile_header(&hdr) else {
                    send_ack(out, false);
                    return;
                };
                let Ok(size_usize) = usize::try_from(size) else {
                    send_ack(out, false);
                    return;
                };
                if size_usize > MAX_CONTROL_SIZE {
                    send_ack(out, false);
                    return;
                }
                send_ack(out, true);
                let mut buf = vec![0u8; size_usize];
                if inp.read_exact(&mut buf).is_err() {
                    send_ack(out, false);
                    return;
                }
                let mut nul = [0u8; 1];
                if inp.read_exact(&mut nul).is_err() || nul[0] != 0 {
                    send_ack(out, false);
                    return;
                }
                let meta = parse_control_file(&String::from_utf8_lossy(&buf));
                if data_spools.is_empty() {
                    control = Some(meta);
                    send_ack(out, true);
                } else {
                    // BUG-45: Submit ALL buffered data files using the control metadata
                    // and retain `control` in case additional data files follow.
                    let mut all_ok = true;
                    for mut spool in data_spools.drain(..) {
                        if !submit_print_job(cfg, &queue, &meta, &mut spool) {
                            all_ok = false;
                        }
                    }
                    total_spool_bytes = 0;
                    control = Some(meta);
                    send_ack(out, all_ok);
                }
            }
            0x03 => {
                // Receive data file (streamed to bounded unlinked temp spool file)
                let Some(hdr) = read_line(inp) else {
                    send_ack(out, false);
                    return;
                };
                let Some((size, _name)) = parse_subfile_header(&hdr) else {
                    send_ack(out, false);
                    return;
                };
                let Some(next_total) = total_spool_bytes.checked_add(size) else {
                    send_ack(out, false);
                    return;
                };
                if size > cfg.max_job_size
                    || next_total > cfg.max_job_size
                    || data_spools.len() >= MAX_DATA_FILES_PER_JOB
                {
                    send_ack(out, false);
                    return;
                }
                let Ok(mut spool) = TempSpool::create(&cfg.spool_dir) else {
                    send_ack(out, false);
                    return;
                };
                send_ack(out, true);
                if spool.fill_exact(inp, size).is_err() {
                    send_ack(out, false);
                    return;
                }
                let mut nul = [0u8; 1];
                if inp.read_exact(&mut nul).is_err() || nul[0] != 0 {
                    send_ack(out, false);
                    return;
                }
                if let Some(ref meta) = control {
                    // BUG-45: Keep `control` active so subsequent data files in a
                    // multi-file job inherit the same control metadata instead of
                    // falling back to default `"lpd"` metadata.
                    let ok = submit_print_job(cfg, &queue, meta, &mut spool);
                    send_ack(out, ok);
                } else {
                    total_spool_bytes = next_total;
                    data_spools.push(spool);
                    send_ack(out, true);
                }
            }
            _ => {
                send_ack(out, false);
                return;
            }
        }
    }

    // If EOF arrived with buffered data files and no control file, submit all of them.
    if !data_spools.is_empty() {
        let meta = control.unwrap_or_default();
        for mut spool in data_spools {
            let _ = submit_print_job(cfg, &queue, &meta, &mut spool);
        }
    }
}

fn submit_print_job(cfg: &Config, queue: &str, meta: &ControlMeta, spool: &mut TempSpool) -> bool {
    let mut msg = IppMessage::new(ops::op::PRINT_JOB);
    let mut op = op_group(cfg.ipp_port, queue);
    let user = meta.user.as_deref().unwrap_or("lpd");
    let title = meta
        .title
        .as_deref()
        .or(meta.filename.as_deref())
        .unwrap_or("lpd job");

    op.attributes.push(Attribute::new(
        "requesting-user-name",
        tags::NAME,
        vec![Value::Name(Text::from(user))],
    ));
    op.attributes.push(Attribute::new(
        "job-name",
        tags::NAME,
        vec![Value::Name(Text::from(title))],
    ));
    op.attributes.push(Attribute::new(
        "document-format",
        tags::MIMETYPE,
        vec![Value::MimeMediaType(Text::from(meta.format.clone()))],
    ));
    if let Some(host) = &meta.host {
        op.attributes.push(Attribute::new(
            "job-originating-host-name",
            tags::NAME,
            vec![Value::Name(Text::from(host.clone()))],
        ));
    }
    msg.groups.push(op);

    if meta.copies > 1 {
        let mut job = Group::new(tags::JOB);
        job.attributes.push(Attribute::new(
            "copies",
            tags::INTEGER,
            vec![Value::Integer(meta.copies)],
        ));
        msg.groups.push(job);
    }

    let resource = format!("/printers/{queue}");
    ipp_call(cfg, &resource, &msg, Some(spool)).is_some_and(|r| r.code < 0x0100)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct JobSummary {
    id: i32,
    user: String,
    name: String,
    state: i32,
    k_octets: i32,
}

fn attr_str(attr: &Attribute) -> Option<String> {
    attr.values.first().and_then(|v| match v {
        Value::Text(t) | Value::Name(t) | Value::Keyword(t) => {
            Some(String::from_utf8_lossy(&t.0).into_owned())
        }
        _ => None,
    })
}

fn attr_int(attr: &Attribute) -> Option<i32> {
    attr.values.first().and_then(|v| match *v {
        Value::Integer(n) | Value::Enum(n) => Some(n),
        _ => None,
    })
}

/// Extract all job records from a `Get-Jobs` IPP response (handles both
/// separate `tags::JOB` groups and separator-delimited groups).
fn extract_jobs(resp: &IppMessage) -> Vec<JobSummary> {
    let mut jobs = Vec::new();
    for g in &resp.groups {
        if g.tag != tags::JOB {
            continue;
        }
        let mut cur: Option<JobSummary> = None;
        for attr in &g.attributes {
            if attr.is_separator() {
                if let Some(j) = cur.take() {
                    if j.id > 0 {
                        jobs.push(j);
                    }
                }
                continue;
            }
            let entry = cur.get_or_insert_with(|| JobSummary {
                id: 0,
                user: "unknown".into(),
                name: "untitled".into(),
                state: 3,
                k_octets: 0,
            });
            match attr.name.as_str().as_ref() {
                "job-id" => {
                    if let Some(id) = attr_int(attr) {
                        entry.id = id;
                    }
                }
                "job-originating-user-name" => {
                    if let Some(u) = attr_str(attr) {
                        entry.user = sanitize_text(&u, 64);
                    }
                }
                "job-name" => {
                    if let Some(n) = attr_str(attr) {
                        entry.name = sanitize_text(&n, 128);
                    }
                }
                "job-state" => {
                    if let Some(s) = attr_int(attr) {
                        entry.state = s;
                    }
                }
                "job-k-octets" => {
                    if let Some(k) = attr_int(attr) {
                        entry.k_octets = k;
                    }
                }
                _ => {}
            }
        }
        if let Some(j) = cur {
            if j.id > 0 {
                jobs.push(j);
            }
        }
    }
    jobs
}

fn fetch_queue_jobs(cfg: &Config, queue: &str) -> Option<Vec<JobSummary>> {
    let mut msg = IppMessage::new(ops::op::GET_JOBS);
    let mut op = op_group(cfg.ipp_port, queue);
    op.attributes.push(Attribute::new(
        "which-jobs",
        tags::KEYWORD,
        vec![Value::Keyword(Text::from("not-completed"))],
    ));
    op.attributes.push(Attribute::new(
        "requested-attributes",
        tags::KEYWORD,
        vec![
            Value::Keyword(Text::from("job-id")),
            Value::Keyword(Text::from("job-name")),
            Value::Keyword(Text::from("job-originating-user-name")),
            Value::Keyword(Text::from("job-state")),
            Value::Keyword(Text::from("job-k-octets")),
        ],
    ));
    msg.groups.push(op);

    let resp = ipp_call(cfg, &format!("/printers/{queue}"), &msg, None)?;
    if resp.code >= 0x0100 {
        return None;
    }
    Some(extract_jobs(&resp))
}

fn format_rank(idx: usize, state: i32) -> String {
    if state == 5 {
        return "active".to_string();
    }
    let n = idx + 1;
    let suffix = match (n % 10, n % 100) {
        (1, x) if x != 11 => "st",
        (2, x) if x != 12 => "nd",
        (3, x) if x != 13 => "rd",
        _ => "th",
    };
    format!("{n}{suffix}")
}

/// `03`/`04` — send real queue state (`Get-Jobs`) in short or long BSD format.
fn queue_state(cfg: &Config, inp: &mut impl Read, out: &mut impl Write, long: bool) {
    let Some(line) = read_line(inp) else {
        return;
    };
    let mut parts = line.split_whitespace();
    let Some(queue) = parts.next() else {
        let _ = writeln!(out, "invalid queue");
        return;
    };
    if !validate_queue(queue) {
        let _ = writeln!(out, "invalid queue");
        return;
    }
    let filters: Vec<&str> = parts.collect();

    let Some(all_jobs) = fetch_queue_jobs(cfg, queue) else {
        let _ = writeln!(out, "{queue}: daemon unavailable");
        return;
    };
    let jobs: Vec<&JobSummary> = all_jobs
        .iter()
        .filter(|j| {
            filters.is_empty()
                || filters
                    .iter()
                    .any(|&f| f == j.user || f.parse::<i32>().ok() == Some(j.id))
        })
        .collect();

    let _ = writeln!(out, "{queue} is ready");
    if jobs.is_empty() {
        let _ = writeln!(out, "no entries");
        return;
    }
    if long {
        for (i, j) in jobs.iter().enumerate() {
            let rank = format_rank(i, j.state);
            let bytes = i64::from(j.k_octets.max(0)) * 1024;
            let _ = writeln!(out, "{}: {rank} [job {}]", j.user, j.id);
            let _ = writeln!(out, "        {}    {bytes} bytes", j.name);
        }
    } else {
        let _ = writeln!(
            out,
            "Rank    Owner   Job     File(s)                         Total Size"
        );
        for (i, j) in jobs.iter().enumerate() {
            let rank = format_rank(i, j.state);
            let bytes = i64::from(j.k_octets.max(0)) * 1024;
            let _ = writeln!(
                out,
                "{rank:<7} {:<7} {:<7} {:<31} {bytes} bytes",
                j.user, j.id, j.name
            );
        }
    }
}

/// `05` — remove jobs via IPP `Cancel-Job` (disabled by default behind
/// `cfg.allow_remove_jobs`, `BUG-102`).
fn remove_jobs(cfg: &Config, inp: &mut impl Read, out: &mut impl Write) {
    let Some(line) = read_line(inp) else {
        send_ack(out, false);
        return;
    };
    if !cfg.allow_remove_jobs {
        send_ack(out, false);
        return;
    }
    let mut parts = line.split_whitespace();
    let Some(queue) = parts.next() else {
        send_ack(out, false);
        return;
    };
    if !validate_queue(queue) {
        send_ack(out, false);
        return;
    }
    // BUG-102: Fall back to `"lpd"` whenever `agent` is absent or sanitizes to empty.
    let agent = parts
        .next()
        .map(|a| sanitize_text(a, 127))
        .filter(|a| !a.is_empty())
        .unwrap_or_else(|| "lpd".to_string());
    let targets: Vec<&str> = parts.collect();

    let mut job_ids: Vec<i32> = targets
        .iter()
        .filter_map(|t| t.parse::<i32>().ok())
        .filter(|&id| id > 0)
        .collect();

    if job_ids.is_empty() {
        let Some(jobs) = fetch_queue_jobs(cfg, queue) else {
            send_ack(out, false);
            return;
        };
        let cancel_all = targets.contains(&"-all");
        for j in jobs {
            if cancel_all
                || targets.iter().any(|&t| t == j.user)
                || (targets.is_empty() && j.user == agent)
            {
                job_ids.push(j.id);
                if targets.is_empty() {
                    break;
                }
            }
        }
    }

    if job_ids.is_empty() {
        send_ack(out, true);
        return;
    }

    let mut all_ok = true;
    for id in job_ids {
        let mut msg = IppMessage::new(ops::op::CANCEL_JOB);
        let mut op = op_group(cfg.ipp_port, queue);
        op.attributes.push(Attribute::new(
            "job-id",
            tags::INTEGER,
            vec![Value::Integer(id)],
        ));
        op.attributes.push(Attribute::new(
            "requesting-user-name",
            tags::NAME,
            vec![Value::Name(Text::from(agent.clone()))],
        ));
        msg.groups.push(op);
        let ok = ipp_call(cfg, &format!("/printers/{queue}"), &msg, None)
            .is_some_and(|r| r.code < 0x0100);
        if !ok {
            all_ok = false;
        }
    }
    send_ack(out, all_ok);
}

fn session(cfg: &Config, inp: &mut impl Read, out: &mut impl Write) -> std::process::ExitCode {
    let mut cmd = [0u8; 1];
    if inp.read_exact(&mut cmd).is_err() {
        return std::process::ExitCode::FAILURE;
    }
    match cmd[0] {
        // 0x01 (print waiting jobs) — validate queue and ACK.
        0x01 => {
            let valid = read_line(inp).is_some_and(|q| validate_queue(q.trim()));
            send_ack(out, valid);
        }
        0x02 => receive_job(cfg, inp, out),
        0x03 | 0x04 => queue_state(cfg, inp, out, cmd[0] == 0x04),
        0x05 => remove_jobs(cfg, inp, out),
        _ => send_ack(out, false),
    }
    std::process::ExitCode::SUCCESS
}

#[cfg(unix)]
fn apply_client_io_timeouts(timeout: Duration) {
    use std::os::fd::AsRawFd;
    // BUG-45: Apply SO_RCVTIMEO/SO_SNDTIMEO to client socket fds 0 and 1
    // (gracefully ignored when stdin/stdout are pipes or regular files).
    let _ = sys::set_socket_timeouts(io::stdin().as_raw_fd(), timeout);
    let _ = sys::set_socket_timeouts(io::stdout().as_raw_fd(), timeout);
}

fn main() -> std::process::ExitCode {
    let args: Vec<String> = env::args().collect();
    let Some(cfg) = Config::from_env_and_args(&args) else {
        eprintln!("cups-lpd: invalid IPP_PORT configuration");
        return std::process::ExitCode::FAILURE;
    };
    #[cfg(unix)]
    apply_client_io_timeouts(cfg.io_timeout);
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut inp = stdin.lock();
    let mut out = stdout.lock();
    let code = session(&cfg, &mut inp, &mut out);
    let _ = out.flush();
    code
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use std::net::TcpListener;
    use std::thread;

    fn read_http_req(stream: &mut impl Read) -> (String, Vec<u8>) {
        let mut r = BufReader::new(stream);
        let mut hdr = String::new();
        let mut cl = 0usize;
        loop {
            let mut line = String::new();
            let n = r.read_line(&mut line).unwrap();
            if n == 0 || line == "\r\n" {
                break;
            }
            if let Some((k, v)) = line.split_once(':') {
                if k.eq_ignore_ascii_case("content-length") {
                    cl = v.trim().parse().unwrap_or(0);
                }
            }
            hdr.push_str(&line);
        }
        let mut body = vec![0u8; cl];
        r.read_exact(&mut body).unwrap();
        (hdr, body)
    }

    fn test_cfg(port: u16, max_job_size: u64) -> Config {
        Config {
            ipp_port: port,
            max_job_size,
            connect_timeout: Duration::from_secs(5),
            io_timeout: Duration::from_secs(5),
            spool_dir: env::temp_dir(),
            _private_spool_dir: None,
            allow_remove_jobs: false,
        }
    }

    fn test_cfg_allow_remove(port: u16, max_job_size: u64) -> Config {
        let mut cfg = test_cfg(port, max_job_size);
        cfg.allow_remove_jobs = true;
        cfg
    }

    #[test]
    fn validation_and_control_file_parsing() {
        assert_eq!(parse_ipp_port(None), Some(631));
        assert_eq!(parse_ipp_port(Some("8631")), Some(8631));
        assert_eq!(parse_ipp_port(Some("0")), None);
        assert_eq!(parse_ipp_port(Some("631\r\nX-Inject: 1")), None);
        assert_eq!(parse_ipp_port(Some("")), None);

        assert!(validate_queue("office_hp-1.2"));
        for bad in [
            "",
            "-bad",
            "..",
            ".",
            "a/b",
            "q?x=1",
            "q\r\nHost: evil",
            "q with space",
            "q%20x",
        ] {
            assert!(!validate_queue(bad), "expected reject: {bad}");
        }

        let ctrl = "Hclient.lan\nPalice\nJQuarterly Report\nldfA001client\nldfA001client\nUdfA001client\nNreport.pdf\n";
        let m = parse_control_file(ctrl);
        assert_eq!(m.host.as_deref(), Some("client.lan"));
        assert_eq!(m.user.as_deref(), Some("alice"));
        assert_eq!(m.title.as_deref(), Some("Quarterly Report"));
        assert_eq!(m.filename.as_deref(), Some("report.pdf"));
        assert_eq!(m.format, "application/octet-stream");
        assert_eq!(m.copies, 2);

        let ps = parse_control_file("odfA001h\n");
        assert_eq!(ps.format, "application/postscript");
        let txt = parse_control_file("fdfA001h\n");
        assert_eq!(txt.format, "text/plain");
    }

    #[test]
    fn receive_job_supports_both_orders_and_blocks_oversized_oom() {
        // Test 1: Oversized size header immediately NACKs without OOM!
        let cfg_small = test_cfg(631, 1024);
        let wire_oom = b"\x02lp\n\x03999999999999 dfA001h\n";
        let mut out = Vec::new();
        assert_eq!(
            session(&cfg_small, &mut Cursor::new(wire_oom.to_vec()), &mut out),
            std::process::ExitCode::SUCCESS
        );
        assert_eq!(out, vec![0, 1]); // queue ACK, then immediate NACK!

        // Test 2: Data-before-control AND control-before-data both deliver control metadata + data!
        for data_first in [false, true] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let srv = thread::spawn(move || {
                let (mut s, _) = listener.accept().unwrap();
                let (hdr, body) = read_http_req(&mut s);
                assert!(hdr.starts_with("POST /printers/office HTTP/1.1\r\n"));
                let (msg, off) = ipp_codec::decode(&body).unwrap();
                assert_eq!(msg.code, ops::op::PRINT_JOB);
                assert_eq!(&body[off..], b"HELLO-LPD-STREAM");
                assert_eq!(
                    msg.find(tags::OPERATION, "requesting-user-name")
                        .unwrap()
                        .values[0],
                    Value::Name(Text::from("bob"))
                );
                assert_eq!(
                    msg.find(tags::OPERATION, "job-name").unwrap().values[0],
                    Value::Name(Text::from("Invoice 9"))
                );
                assert_eq!(
                    msg.find(tags::JOB, "copies").unwrap().values[0],
                    Value::Integer(2)
                );

                // Reply with chunked IPP OK response.
                let reply = ipp_codec::encode(&IppMessage::new(ops::status::OK)).unwrap();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n",
                    reply.len()
                );
                s.write_all(resp.as_bytes()).unwrap();
                s.write_all(&reply).unwrap();
                s.write_all(b"\r\n0\r\n\r\n").unwrap();
            });

            let ctrl = b"Hworkstation\nPbob\nJInvoice 9\nldfA001h\nldfA001h\n";
            let data = b"HELLO-LPD-STREAM";
            let mut wire = Vec::new();
            wire.extend_from_slice(b"\x02office\n");
            let push_ctrl = |w: &mut Vec<u8>| {
                w.push(0x02);
                w.extend_from_slice(format!("{} cfA001h\n", ctrl.len()).as_bytes());
                w.extend_from_slice(ctrl);
                w.push(0);
            };
            let push_data = |w: &mut Vec<u8>| {
                w.push(0x03);
                w.extend_from_slice(format!("{} dfA001h\n", data.len()).as_bytes());
                w.extend_from_slice(data);
                w.push(0);
            };
            if data_first {
                push_data(&mut wire);
                push_ctrl(&mut wire);
            } else {
                push_ctrl(&mut wire);
                push_data(&mut wire);
            }

            let mut out = Vec::new();
            let cfg = test_cfg_allow_remove(port, 1024 * 1024);
            assert_eq!(
                session(&cfg, &mut Cursor::new(wire), &mut out),
                std::process::ExitCode::SUCCESS
            );
            assert_eq!(out, vec![0, 0, 0, 0, 0]);
            srv.join().unwrap();
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn queue_state_and_remove_jobs_forward_real_ipp() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = thread::spawn(move || {
            // 1. Short Get-Jobs
            // 2. Long Get-Jobs
            for _ in 0..2 {
                let (mut s, _) = listener.accept().unwrap();
                let (_, body) = read_http_req(&mut s);
                let (req, _) = ipp_codec::decode(&body).unwrap();
                assert_eq!(req.code, ops::op::GET_JOBS);

                let mut resp_msg = IppMessage::new(ops::status::OK);
                let mut g = Group::new(tags::JOB);
                g.attributes.push(Attribute::new(
                    "job-id",
                    tags::INTEGER,
                    vec![Value::Integer(11)],
                ));
                g.attributes.push(Attribute::new(
                    "job-originating-user-name",
                    tags::NAME,
                    vec![Value::Name(Text::from("alice"))],
                ));
                g.attributes.push(Attribute::new(
                    "job-name",
                    tags::NAME,
                    vec![Value::Name(Text::from("Doc1"))],
                ));
                g.attributes.push(Attribute::new(
                    "job-state",
                    tags::ENUM,
                    vec![Value::Enum(5)],
                ));
                g.attributes.push(Attribute::new(
                    "job-k-octets",
                    tags::INTEGER,
                    vec![Value::Integer(4)],
                ));
                g.attributes.push(Attribute::separator());
                g.attributes.push(Attribute::new(
                    "job-id",
                    tags::INTEGER,
                    vec![Value::Integer(12)],
                ));
                g.attributes.push(Attribute::new(
                    "job-originating-user-name",
                    tags::NAME,
                    vec![Value::Name(Text::from("bob"))],
                ));
                g.attributes.push(Attribute::new(
                    "job-name",
                    tags::NAME,
                    vec![Value::Name(Text::from("Doc2"))],
                ));
                g.attributes.push(Attribute::new(
                    "job-state",
                    tags::ENUM,
                    vec![Value::Enum(3)],
                ));
                g.attributes.push(Attribute::new(
                    "job-k-octets",
                    tags::INTEGER,
                    vec![Value::Integer(2)],
                ));
                resp_msg.groups.push(g);

                let enc = ipp_codec::encode(&resp_msg).unwrap();
                let hdr = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", enc.len());
                s.write_all(hdr.as_bytes()).unwrap();
                s.write_all(&enc).unwrap();
            }

            // 3. Cancel-Job for explicit job 11
            let (mut s, _) = listener.accept().unwrap();
            let (_, body) = read_http_req(&mut s);
            let (req, _) = ipp_codec::decode(&body).unwrap();
            assert_eq!(req.code, ops::op::CANCEL_JOB);
            assert_eq!(
                req.find(tags::OPERATION, "job-id").unwrap().values[0],
                Value::Integer(11)
            );
            let enc = ipp_codec::encode(&IppMessage::new(ops::status::OK)).unwrap();
            let hdr = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", enc.len());
            s.write_all(hdr.as_bytes()).unwrap();
            s.write_all(&enc).unwrap();
        });

        let cfg = test_cfg_allow_remove(port, 1024 * 1024);

        // Short queue state (0x03)
        let mut out_short = Vec::new();
        assert_eq!(
            session(
                &cfg,
                &mut Cursor::new(b"\x03office\n".to_vec()),
                &mut out_short,
            ),
            std::process::ExitCode::SUCCESS
        );
        let short_txt = String::from_utf8(out_short).unwrap();
        assert!(short_txt.contains("office is ready"));
        assert!(short_txt.contains("active"));
        assert!(short_txt.contains("alice"));
        assert!(short_txt.contains("Doc1"));
        assert!(short_txt.contains("2nd"));
        assert!(short_txt.contains("bob"));

        // Long queue state (0x04) filtered to alice
        let mut out_long = Vec::new();
        assert_eq!(
            session(
                &cfg,
                &mut Cursor::new(b"\x04office alice\n".to_vec()),
                &mut out_long,
            ),
            std::process::ExitCode::SUCCESS
        );
        let long_txt = String::from_utf8(out_long).unwrap();
        assert!(long_txt.contains("alice: active [job 11]"));
        assert!(!long_txt.contains("bob"));

        // Remove job (0x05)
        let mut out_rm = Vec::new();
        assert_eq!(
            session(
                &cfg,
                &mut Cursor::new(b"\x05office alice 11\n".to_vec()),
                &mut out_rm,
            ),
            std::process::ExitCode::SUCCESS
        );
        assert_eq!(out_rm, vec![0]);

        srv.join().unwrap();
    }

    #[test]
    fn command_edge_cases_abort_invalid_and_ranks() {
        assert_eq!(format_rank(0, 5), "active");
        assert_eq!(format_rank(0, 3), "1st");
        assert_eq!(format_rank(1, 3), "2nd");
        assert_eq!(format_rank(2, 3), "3rd");
        assert_eq!(format_rank(3, 3), "4th");
        assert_eq!(format_rank(10, 3), "11th");

        let cfg = test_cfg(1, 1024); // closed port

        // 0x01 print waiting
        let mut out = Vec::new();
        assert_eq!(
            session(&cfg, &mut Cursor::new(b"\x01lp\n".to_vec()), &mut out),
            std::process::ExitCode::SUCCESS
        );
        assert_eq!(out, vec![0]);

        // 0x02 invalid queue & abort subcommand
        let mut out2 = Vec::new();
        assert_eq!(
            session(&cfg, &mut Cursor::new(b"\x02../bad\n".to_vec()), &mut out2),
            std::process::ExitCode::SUCCESS
        );
        assert_eq!(out2, vec![1]);

        let mut out_abort = Vec::new();
        assert_eq!(
            session(
                &cfg,
                &mut Cursor::new(b"\x02lp\n\x01".to_vec()),
                &mut out_abort,
            ),
            std::process::ExitCode::SUCCESS
        );
        assert_eq!(out_abort, vec![0, 0]);

        // 0x03 invalid queue & unavailable daemon
        let mut out_q = Vec::new();
        assert_eq!(
            session(&cfg, &mut Cursor::new(b"\x03../bad\n".to_vec()), &mut out_q),
            std::process::ExitCode::SUCCESS
        );
        assert!(String::from_utf8(out_q).unwrap().contains("invalid queue"));

        let mut out_down = Vec::new();
        assert_eq!(
            session(&cfg, &mut Cursor::new(b"\x03lp\n".to_vec()), &mut out_down),
            std::process::ExitCode::SUCCESS
        );
        assert!(String::from_utf8(out_down)
            .unwrap()
            .contains("daemon unavailable"));

        // 0x05 invalid queue & unknown cmd & empty input
        let mut out_rm_bad = Vec::new();
        assert_eq!(
            session(
                &cfg,
                &mut Cursor::new(b"\x05../bad alice\n".to_vec()),
                &mut out_rm_bad,
            ),
            std::process::ExitCode::SUCCESS
        );
        assert_eq!(out_rm_bad, vec![1]);

        let mut out_unk = Vec::new();
        assert_eq!(
            session(&cfg, &mut Cursor::new(b"\x99".to_vec()), &mut out_unk),
            std::process::ExitCode::SUCCESS
        );
        assert_eq!(out_unk, vec![1]);

        let mut out_eof = Vec::new();
        assert_eq!(
            session(&cfg, &mut Cursor::new(Vec::new()), &mut out_eof),
            std::process::ExitCode::FAILURE
        );
        let _ = Config::from_env();
    }

    #[test]
    fn http_reader_spool_and_protocol_error_paths() {
        // TempSpool truncated fill_exact & invalid dir error.
        let mut sp = TempSpool::create(&env::temp_dir()).unwrap();
        assert!(sp
            .fill_exact(&mut Cursor::new(b"short".to_vec()), 100)
            .is_err());
        assert!(TempSpool::create(Path::new("/nonexistent-cups-lpd-dir-xyz")).is_err());

        // read_http_response_body: non-200, close-delimited, bad CL, bad chunk CRLF, empty.
        assert!(
            read_http_response_body(&mut Cursor::new(b"HTTP/1.1 500 Err\r\n\r\n".to_vec()))
                .is_none()
        );
        assert_eq!(
            read_http_response_body(&mut Cursor::new(b"HTTP/1.1 200 OK\r\n\r\nraw".to_vec()))
                .unwrap(),
            b"raw"
        );
        assert!(read_http_response_body(&mut Cursor::new(
            b"HTTP/1.1 200 OK\r\nContent-Length: 99999999\r\n\r\n".to_vec()
        ))
        .is_none());
        assert!(read_http_response_body(&mut Cursor::new(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nabXX".to_vec()
        ))
        .is_none());
        assert!(read_http_response_body(&mut Cursor::new(Vec::new())).is_none());
        // Additional HTTP & line-length & sanitize edge cases.
        let giant_http = format!(
            "HTTP/1.1 200 OK\r\nX: {}\r\n\r\n",
            "a".repeat(MAX_HTTP_HEADER_BYTES + 8)
        );
        assert!(read_http_response_body(&mut Cursor::new(giant_http.into_bytes())).is_none());
        let huge_chunk = format!(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n",
            MAX_HTTP_BODY_BYTES + 1
        );
        assert!(read_http_response_body(&mut Cursor::new(huge_chunk.into_bytes())).is_none());
        assert!(read_http_response_body(&mut Cursor::new(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nZZ\r\n".to_vec()
        ))
        .is_none());
        let mut huge_eof = b"HTTP/1.1 200 OK\r\n\r\n".to_vec();
        huge_eof.resize(huge_eof.len() + MAX_HTTP_BODY_BYTES + 16, b'x');
        assert!(read_http_response_body(&mut Cursor::new(huge_eof)).is_none());
        assert!(read_line(&mut Cursor::new(vec![b'a'; MAX_LINE_LEN + 10])).is_none());
        assert!(parse_subfile_header("5 ").is_none());
        assert_eq!(sanitize_text("ab\x07cd\x00ef", 4), "abcd");
        let ctrl_misc = parse_control_file("\nCbanner\nLalice\n");
        assert_eq!(ctrl_misc.copies, 1);

        // receive_job, queue_state, and remove_jobs EOF / empty-line edge cases.
        let cfg = test_cfg(1, 1024);
        for wire in [
            &b"\x02lp\n\x02"[..],
            &b"\x02lp\n\x02badhdr\n"[..],
            &b"\x02lp\n\x02999999 cfA001h\n"[..],
            &b"\x02lp\n\x025 cfA001h\nabc"[..],
            &b"\x02lp\n\x022 cfA001h\nhi\x01"[..],
            &b"\x02lp\n\x03"[..],
            &b"\x02lp\n\x03badhdr\n"[..],
            &b"\x02lp\n\x035 dfA001h\nabc"[..],
            &b"\x02lp\n\x032 dfA001h\nhi\x01"[..],
            &b"\x02lp\n\x7f"[..],
            &b"\x02"[..],
            &b"\x05"[..],
            &b"\x05\n"[..],
        ] {
            let mut out = Vec::new();
            assert_eq!(
                session(&cfg, &mut Cursor::new(wire.to_vec()), &mut out),
                std::process::ExitCode::SUCCESS
            );
            assert_eq!(out.last().copied(), Some(1), "expected NACK for {wire:?}");
        }
        let mut out_qs_eof = Vec::new();
        assert_eq!(
            session(&cfg, &mut Cursor::new(b"\x03".to_vec()), &mut out_qs_eof),
            std::process::ExitCode::SUCCESS
        );
        assert_eq!(out_qs_eof, [] as [u8; 0]);
        let mut out_qs_empty = Vec::new();
        assert_eq!(
            session(
                &cfg,
                &mut Cursor::new(b"\x03\n".to_vec()),
                &mut out_qs_empty,
            ),
            std::process::ExitCode::SUCCESS
        );
        assert!(String::from_utf8(out_qs_empty)
            .unwrap()
            .contains("invalid queue"));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn data_only_empty_queue_and_remove_job_fallback() {
        let cfg = test_cfg(1, 1024);

        // Data-only job (EOF without control file) still submits cleanly!
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = thread::spawn(move || {
            // 1. Data-only Print-Job
            let (mut s1, _) = listener.accept().unwrap();
            let (_, body1) = read_http_req(&mut s1);
            let (req1, off1) = ipp_codec::decode(&body1).unwrap();
            assert_eq!(req1.code, ops::op::PRINT_JOB);
            assert_eq!(&body1[off1..], b"solo");
            let r1 = ipp_codec::encode(&IppMessage::new(ops::status::OK)).unwrap();
            s1.write_all(
                format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", r1.len()).as_bytes(),
            )
            .unwrap();
            s1.write_all(&r1).unwrap();

            // 2. Empty queue Get-Jobs
            let (mut s2, _) = listener.accept().unwrap();
            let _ = read_http_req(&mut s2);
            let r2 = ipp_codec::encode(&IppMessage::new(ops::status::OK)).unwrap();
            s2.write_all(
                format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", r2.len()).as_bytes(),
            )
            .unwrap();
            s2.write_all(&r2).unwrap();

            // 3. remove_jobs (no explicit ID -> Get-Jobs then Cancel-Job)
            let (mut s3, _) = listener.accept().unwrap();
            let _ = read_http_req(&mut s3);
            let mut gj = IppMessage::new(ops::status::OK);
            let mut g = Group::new(tags::JOB);
            g.attributes.push(Attribute::new(
                "job-id",
                tags::INTEGER,
                vec![Value::Integer(77)],
            ));
            g.attributes.push(Attribute::new(
                "job-originating-user-name",
                tags::NAME,
                vec![Value::Name(Text::from("alice"))],
            ));
            gj.groups.push(g);
            let r3 = ipp_codec::encode(&gj).unwrap();
            s3.write_all(
                format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", r3.len()).as_bytes(),
            )
            .unwrap();
            s3.write_all(&r3).unwrap();

            let (mut s4, _) = listener.accept().unwrap();
            let (_, b4) = read_http_req(&mut s4);
            let (req4, _) = ipp_codec::decode(&b4).unwrap();
            assert_eq!(req4.code, ops::op::CANCEL_JOB);
            let r4 =
                ipp_codec::encode(&IppMessage::new(ops::status::ERROR_NOT_AUTHORIZED)).unwrap();
            s4.write_all(
                format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", r4.len()).as_bytes(),
            )
            .unwrap();
            s4.write_all(&r4).unwrap();

            // 4. remove_jobs with empty queue -> ACK without Cancel-Job.
            let (mut s5, _) = listener.accept().unwrap();
            let _ = read_http_req(&mut s5);
            let r5 = ipp_codec::encode(&IppMessage::new(ops::status::OK)).unwrap();
            s5.write_all(
                format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", r5.len()).as_bytes(),
            )
            .unwrap();
            s5.write_all(&r5).unwrap();
        });

        let cfg_live = test_cfg_allow_remove(port, 1024 * 1024);
        let mut out_solo = Vec::new();
        assert_eq!(
            session(
                &cfg_live,
                &mut Cursor::new(b"\x02lp\n\x034 dfA001h\nsolo\0".to_vec()),
                &mut out_solo,
            ),
            std::process::ExitCode::SUCCESS
        );
        assert_eq!(out_solo, vec![0, 0, 0]);

        let mut out_empty = Vec::new();
        assert_eq!(
            session(
                &cfg_live,
                &mut Cursor::new(b"\x03lp\n".to_vec()),
                &mut out_empty,
            ),
            std::process::ExitCode::SUCCESS
        );
        assert!(String::from_utf8(out_empty).unwrap().contains("no entries"));

        // remove_jobs without explicit ID finds job 77 -> Cancel-Job returns NOT_AUTHORIZED -> NACK(1).
        let mut out_rm_deny = Vec::new();
        assert_eq!(
            session(
                &cfg_live,
                &mut Cursor::new(b"\x05lp alice\n".to_vec()),
                &mut out_rm_deny,
            ),
            std::process::ExitCode::SUCCESS
        );
        assert_eq!(out_rm_deny, vec![1]);

        // remove_jobs on empty queue with -all -> ACK(0).
        let mut out_rm_none = Vec::new();
        assert_eq!(
            session(
                &cfg_live,
                &mut Cursor::new(b"\x05lp alice -all\n".to_vec()),
                &mut out_rm_none,
            ),
            std::process::ExitCode::SUCCESS
        );
        assert_eq!(out_rm_none, vec![0]);

        // remove_jobs when daemon unreachable -> NACK(1).
        let mut out_rm_down = Vec::new();
        assert_eq!(
            session(
                &cfg,
                &mut Cursor::new(b"\x05lp alice\n".to_vec()),
                &mut out_rm_down,
            ),
            std::process::ExitCode::SUCCESS
        );
        assert_eq!(out_rm_down, vec![1]);

        srv.join().unwrap();
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn bug_45_cr_flood_abort_lf_and_multifile_jobs() {
        // 1. Infinite/oversized `\r` flood is bounded by MAX_LINE_LEN.
        let mut cr_flood = vec![b'\r'; MAX_LINE_LEN + 10];
        cr_flood.push(b'\n');
        assert!(read_line(&mut Cursor::new(cr_flood)).is_none());

        // 2. RFC 1179 `0x01\n` Abort consumes trailing `\n`, allowing subsequent
        //    control+data subcommands on the same session to succeed.
        // 3. Multi-file jobs work in BOTH orders (2 data files before control, AND
        //    control before 2 data files) submitting ALL files with control metadata!
        for data_first in [true, false] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let srv = thread::spawn(move || {
                let mut payloads = Vec::new();
                for _ in 0..2 {
                    let (mut s, _) = listener.accept().unwrap();
                    let (_, body) = read_http_req(&mut s);
                    let (msg, off) = ipp_codec::decode(&body).unwrap();
                    assert_eq!(msg.code, ops::op::PRINT_JOB);
                    assert_eq!(
                        msg.find(tags::OPERATION, "requesting-user-name")
                            .unwrap()
                            .values[0],
                        Value::Name(Text::from("carol"))
                    );
                    assert_eq!(
                        msg.find(tags::OPERATION, "job-name").unwrap().values[0],
                        Value::Name(Text::from("MultiDoc"))
                    );
                    payloads.push(body[off..].to_vec());
                    let enc = ipp_codec::encode(&IppMessage::new(ops::status::OK)).unwrap();
                    let hdr = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", enc.len());
                    s.write_all(hdr.as_bytes()).unwrap();
                    s.write_all(&enc).unwrap();
                }
                payloads
            });

            let ctrl = b"Hhost1\nPcarol\nJMultiDoc\nldfA001h\n";
            let d1 = b"DOC-ONE";
            let d2 = b"DOC-TWO";
            let mut wire = Vec::new();
            wire.extend_from_slice(b"\x02office\n");
            // First send an aborted partial job followed by `\x01\n`!
            wire.extend_from_slice(b"\x033 dfA000h\nabc\0");
            wire.extend_from_slice(b"\x01\n");

            let push_ctrl = |w: &mut Vec<u8>| {
                w.push(0x02);
                w.extend_from_slice(format!("{} cfA001h\n", ctrl.len()).as_bytes());
                w.extend_from_slice(ctrl);
                w.push(0);
            };
            let push_data = |w: &mut Vec<u8>, name: &str, data: &[u8]| {
                w.push(0x03);
                w.extend_from_slice(format!("{} {name}\n", data.len()).as_bytes());
                w.extend_from_slice(data);
                w.push(0);
            };
            if data_first {
                push_data(&mut wire, "dfA001h", d1);
                push_data(&mut wire, "dfA002h", d2);
                push_ctrl(&mut wire);
            } else {
                push_ctrl(&mut wire);
                push_data(&mut wire, "dfA001h", d1);
                push_data(&mut wire, "dfA002h", d2);
            }

            let mut out = Vec::new();
            let cfg = test_cfg(port, 1024 * 1024);
            assert_eq!(
                session(&cfg, &mut Cursor::new(wire), &mut out),
                std::process::ExitCode::SUCCESS
            );
            assert!(
                out.iter().all(|&b| b == 0),
                "expected all ACKs for data_first={data_first}, got {out:?}"
            );
            let received = srv.join().unwrap();
            assert_eq!(received, vec![d1.to_vec(), d2.to_vec()]);
        }

        // 4. Cumulative size limit across buffered multi-file spools NACKs cleanly.
        let cfg_tiny = test_cfg(1, 10);
        let mut out_cap = Vec::new();
        assert_eq!(
            session(
                &cfg_tiny,
                &mut Cursor::new(b"\x02lp\n\x036 dfA001h\n123456\0\x036 dfA002h\n".to_vec()),
                &mut out_cap,
            ),
            std::process::ExitCode::SUCCESS
        );
        assert_eq!(out_cap, vec![0, 0, 0, 1]);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn bug_102_unlinked_spool_remove_disabled_agent_fallback_eintr_and_100_continue() {
        struct FlakyEintrReader<'a> {
            data: &'a [u8],
            pos: usize,
            flip: bool,
        }
        impl Read for FlakyEintrReader<'_> {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                self.flip = !self.flip;
                if self.flip {
                    return Err(io::Error::new(io::ErrorKind::Interrupted, "eintr"));
                }
                if self.pos >= self.data.len() {
                    return Ok(0);
                }
                buf[0] = self.data[self.pos];
                self.pos += 1;
                Ok(1)
            }
        }

        // 1. TempSpool creates inside private dir and unlinks immediately after open.
        let priv_dir = sys::TempDir::new("cups-lpd-test-").unwrap();
        let mut sp = TempSpool::create(priv_dir.path()).unwrap();
        assert_eq!(
            std::fs::read_dir(priv_dir.path()).unwrap().count(),
            0,
            "TempSpool must unlink immediately on open"
        );
        sp.fill_exact(&mut Cursor::new(b"hello".to_vec()), 5)
            .unwrap();
        let mut back = Vec::new();
        sp.file.read_to_end(&mut back).unwrap();
        assert_eq!(back, b"hello");

        // 2. Remote `0x05` cancel is disabled by default (`allow_remove_jobs == false`).
        let cfg_default = test_cfg(1, 1024);
        assert!(!cfg_default.allow_remove_jobs);
        let mut out_disabled = Vec::new();
        assert_eq!(
            session(
                &cfg_default,
                &mut Cursor::new(b"\x05office victim 11\n".to_vec()),
                &mut out_disabled,
            ),
            std::process::ExitCode::SUCCESS
        );
        assert_eq!(out_disabled, vec![1]);

        // 3. When explicitly enabled, control-only `agent` falls back to `"lpd"`.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let (_, body) = read_http_req(&mut s);
            let (req, _) = ipp_codec::decode(&body).unwrap();
            assert_eq!(req.code, ops::op::CANCEL_JOB);
            assert_eq!(
                req.find(tags::OPERATION, "requesting-user-name")
                    .unwrap()
                    .values[0],
                Value::Name(Text::from("lpd"))
            );
            // Also reply with a `100 Continue` interim response before `200 OK`!
            let enc = ipp_codec::encode(&IppMessage::new(ops::status::OK)).unwrap();
            let resp = format!(
                "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
                enc.len()
            );
            s.write_all(resp.as_bytes()).unwrap();
            s.write_all(&enc).unwrap();
        });
        let cfg_allow = test_cfg_allow_remove(port, 1024);
        let mut out_ctl_agent = Vec::new();
        assert_eq!(
            session(
                &cfg_allow,
                &mut Cursor::new(b"\x05office \x07\x01 99\n".to_vec()),
                &mut out_ctl_agent,
            ),
            std::process::ExitCode::SUCCESS
        );
        assert_eq!(out_ctl_agent, vec![0]);
        srv.join().unwrap();

        // 4. Bounded `1xx` interim response handling (> MAX_INTERIM_RESPONSES fails closed).
        let mut many_100 = Vec::new();
        for _ in 0..=MAX_INTERIM_RESPONSES {
            many_100.extend_from_slice(b"HTTP/1.1 100 Continue\r\n\r\n");
        }
        many_100.extend_from_slice(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
        assert!(read_http_response_body(&mut Cursor::new(many_100)).is_none());

        // 5. `EINTR` retries cleanly in `fill_exact` and `read_http_line`.
        let mut sp2 = TempSpool::create(priv_dir.path()).unwrap();
        let mut flaky = FlakyEintrReader {
            data: b"retry-ok",
            pos: 0,
            flip: false,
        };
        sp2.fill_exact(&mut flaky, 8).unwrap();
        let mut got = Vec::new();
        sp2.file.read_to_end(&mut got).unwrap();
        assert_eq!(got, b"retry-ok");

        let mut flaky_http = FlakyEintrReader {
            data: b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc",
            pos: 0,
            flip: false,
        };
        assert_eq!(
            read_http_response_body(&mut flaky_http).as_deref(),
            Some(b"abc".as_slice())
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn additional_http_abort_extract_and_remove_edge_cases() {
        struct EintrOnceThenBody {
            step: u8,
            body: &'static [u8],
            pos: usize,
        }
        impl Read for EintrOnceThenBody {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                if self.step == 0 {
                    self.step = 1;
                    return Err(io::Error::new(io::ErrorKind::Interrupted, "eintr"));
                }
                if self.pos >= self.body.len() {
                    return Ok(0);
                }
                let n = buf.len().min(self.body.len() - self.pos);
                buf[..n].copy_from_slice(&self.body[self.pos..self.pos + n]);
                self.pos += n;
                Ok(n)
            }
        }
        struct EintrBodyThenErr {
            hdr: &'static [u8],
            pos: usize,
            phase: u8,
        }
        impl Read for EintrBodyThenErr {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                if self.pos < self.hdr.len() {
                    let n = buf.len().min(self.hdr.len() - self.pos);
                    buf[..n].copy_from_slice(&self.hdr[self.pos..self.pos + n]);
                    self.pos += n;
                    return Ok(n);
                }
                match self.phase {
                    0 => {
                        self.phase = 1;
                        Err(io::Error::new(io::ErrorKind::Interrupted, "body eintr"))
                    }
                    _ => Err(io::Error::other("body read boom")),
                }
            }
        }
        struct ErrReader;
        impl Read for ErrReader {
            fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
                Err(io::Error::other("io err"))
            }
        }

        // 1. `read_http_line`: EOF without trailing LF + `EINTR` + hard I/O error.
        let mut budget = 128;
        let mut no_nl = BufReader::new(Cursor::new(b"HTTP/1.1 200 OK".to_vec()));
        assert_eq!(
            read_http_line(&mut no_nl, &mut budget).as_deref(),
            Some("HTTP/1.1 200 OK")
        );

        // 1xx interim response with headers + connection-close body after EINTR.
        let mut interim_with_hdr = EintrOnceThenBody {
            step: 0,
            body: b"HTTP/1.1 100 Continue\r\nX-Interim: 1\r\n\r\nHTTP/1.1 200 OK\r\nX-Other: v\r\n\r\nhi",
            pos: 0,
        };
        assert_eq!(
            read_http_response_body(&mut interim_with_hdr).as_deref(),
            Some(b"hi".as_slice())
        );
        // Body read hitting EINTR then hard I/O error returns None.
        let mut err_body = EintrBodyThenErr {
            hdr: b"HTTP/1.1 200 OK\r\n\r\n",
            pos: 0,
            phase: 0,
        };
        assert!(read_http_response_body(&mut err_body).is_none());

        // 2. `consume_abort_eol` over-length & I/O error, plus `receive_job` abort failure.
        let overlong_abort = vec![b'x'; MAX_LINE_LEN + 2];
        assert!(consume_abort_eol(&mut Cursor::new(overlong_abort.clone())).is_err());
        assert!(consume_abort_eol(&mut ErrReader).is_err());

        let dead_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let dead_port = dead_listener.local_addr().unwrap().port();
        drop(dead_listener);
        let cfg_dead = test_cfg_allow_remove(dead_port, 1024);

        let mut bad_abort_wire = b"lp\n\x01".to_vec();
        bad_abort_wire.extend_from_slice(&overlong_abort);
        let mut out = Vec::new();
        receive_job(&cfg_dead, &mut Cursor::new(bad_abort_wire), &mut out);
        assert_eq!(out, vec![0, 1]);

        // 3. `receive_job`: data-before-control fails when IPP daemon unreachable (`all_ok = false`),
        //    `total_spool_bytes.checked_add` overflow, and `TempSpool::create` failure on missing dir.
        let mut d_then_c = b"lp\n\x033 dfA001h\nabc\x00\x028 cfA001h\nPalice\n\n\x00".to_vec();
        out.clear();
        receive_job(&cfg_dead, &mut Cursor::new(d_then_c.clone()), &mut out);
        assert_eq!(*out.last().unwrap(), 1);
        d_then_c.clear();

        let mut overflow_wire = b"lp\n\x031 dfA001h\na\x00".to_vec();
        overflow_wire.extend_from_slice(format!("\x03{} dfA002h\n", u64::MAX).as_bytes());
        out.clear();
        receive_job(&cfg_dead, &mut Cursor::new(overflow_wire), &mut out);
        assert_eq!(*out.last().unwrap(), 1);

        let mut cfg_bad_spool = test_cfg(dead_port, 1024);
        cfg_bad_spool.spool_dir = PathBuf::from("/nonexistent/yindle-lpd-spool-dir-xyz");
        out.clear();
        receive_job(
            &cfg_bad_spool,
            &mut Cursor::new(b"lp\n\x031 dfA001h\na\x00".to_vec()),
            &mut out,
        );
        assert_eq!(out, vec![0, 1]);

        // 4. `extract_jobs`: non-JOB group skipped, mismatched types, unknown attr, and id==0 skipped.
        let mut resp = IppMessage::new(ops::status::OK);
        resp.groups.push(Group::new(tags::OPERATION));
        let mut jg = Group::new(tags::JOB);
        jg.attributes.push(Attribute::new(
            "job-id",
            tags::NAME,
            vec![Value::Name(Text::from("not-an-int"))],
        ));
        jg.attributes.push(Attribute::new(
            "job-name",
            tags::INTEGER,
            vec![Value::Integer(7)],
        ));
        jg.attributes.push(Attribute::new(
            "job-uri",
            tags::URI,
            vec![Value::Uri(Text::from("ipp://localhost/jobs/1"))],
        ));
        jg.attributes
            .push(Attribute::new("", tags::ZERO, Vec::new()));
        jg.attributes.push(Attribute::new(
            "job-name",
            tags::NAME,
            vec![Value::Name(Text::from("no-id-job"))],
        ));
        resp.groups.push(jg);
        assert_eq!(extract_jobs(&resp), [] as [JobSummary; 0]);

        // 5. `fetch_queue_jobs`: IPP error response (`>= 0x0100`) returns None.
        let err_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let err_port = err_listener.local_addr().unwrap().port();
        let err_srv = thread::spawn(move || {
            let (mut s, _) = err_listener.accept().unwrap();
            let _ = read_http_req(&mut s);
            let enc = ipp_codec::encode(&IppMessage::new(ops::status::ERROR_NOT_FOUND)).unwrap();
            let hdr = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", enc.len());
            s.write_all(hdr.as_bytes()).unwrap();
            s.write_all(&enc).unwrap();
        });
        assert!(fetch_queue_jobs(&test_cfg(err_port, 1024), "lp").is_none());
        err_srv.join().unwrap();

        // 6. `remove_jobs`: empty line, invalid queue, daemon unavailable, and empty targets
        //    cancelling only the first job matching `agent`.
        for wire in [b"\n".as_slice(), b"../bad alice\n", b"lp alice\n"] {
            out.clear();
            remove_jobs(&cfg_dead, &mut Cursor::new(wire.to_vec()), &mut out);
            assert_eq!(out, vec![1]);
        }

        let rm_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let rm_port = rm_listener.local_addr().unwrap().port();
        let rm_srv = thread::spawn(move || {
            // Request 1: Get-Jobs returns 2 jobs owned by alice.
            let (mut s1, _) = rm_listener.accept().unwrap();
            let _ = read_http_req(&mut s1);
            let mut gj = IppMessage::new(ops::status::OK);
            for jid in [10, 11] {
                let mut g = Group::new(tags::JOB);
                g.attributes.push(Attribute::new(
                    "job-id",
                    tags::INTEGER,
                    vec![Value::Integer(jid)],
                ));
                g.attributes.push(Attribute::new(
                    "job-originating-user-name",
                    tags::NAME,
                    vec![Value::Name(Text::from("alice"))],
                ));
                gj.groups.push(g);
            }
            let enc1 = ipp_codec::encode(&gj).unwrap();
            let hdr1 = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", enc1.len());
            s1.write_all(hdr1.as_bytes()).unwrap();
            s1.write_all(&enc1).unwrap();

            // Request 2: Cancel-Job for only job 10 (`targets.is_empty()` breaks after first).
            let (mut s2, _) = rm_listener.accept().unwrap();
            let (_, body2) = read_http_req(&mut s2);
            let (req2, _) = ipp_codec::decode(&body2).unwrap();
            assert_eq!(req2.code, ops::op::CANCEL_JOB);
            assert_eq!(
                req2.find(tags::OPERATION, "job-id").unwrap().values[0],
                Value::Integer(10)
            );
            let enc2 = ipp_codec::encode(&IppMessage::new(ops::status::OK)).unwrap();
            let hdr2 = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", enc2.len());
            s2.write_all(hdr2.as_bytes()).unwrap();
            s2.write_all(&enc2).unwrap();
        });
        out.clear();
        remove_jobs(
            &test_cfg_allow_remove(rm_port, 1024),
            &mut Cursor::new(b"lp alice\n".to_vec()),
            &mut out,
        );
        assert_eq!(out, vec![0]);
        rm_srv.join().unwrap();
    }
}
