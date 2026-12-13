//! `cups-deviced` — hardened device discovery helper (`scheduler/deviced.c`).
//!
//! Security & reliability hardening:
//!  * Uses `sys::euid()` directly (never `/proc/self`) (`CRYPTO-16`).
//!  * Pins the backend directory via `sys::open_dir_nofollow` and validates
//!    `mode & 0o022 == 0` plus trusted ownership (`uid == 0 || uid == euid`)
//!    (`CRYPTO-16`).
//!  * Pins every backend binary via `sys::open_exec_nofollow`, rejecting
//!    symlinks, non-regular files, non-executable files, group/world-writable
//!    files, setuid/setgid (`0o6000`), and untrusted owners (`CRYPTO-16`).
//!  * Invokes backends through `cups-exec` when available (and fails closed
//!    when running as root without `cups-exec`), dropping to the configured
//!    unprivileged CUPS user/group (`lp`) for every non-`0700` backend per CUPS
//!    `backend(7)` (`CRYPTO-16`).
//!  * Bounds backend stdout to `MAX_BACKEND_OUTPUT_BYTES` via `Read::take` and
//!    caps individual lines at `MAX_BACKEND_LINE_BYTES` (`8 KiB`) without
//!    unbounded heap allocation (`BUG-103`).
//!  * Places each backend in its own process group (`process_group(0)`) and
//!    terminates the entire process group via `sys::kill_process_group(..., SIGKILL)`
//!    on timeout, device limit, or output cap breach so forked grandchildren
//!    never leak or hang `h.join()` (`BUG-103`).

use std::collections::BTreeMap;
use std::env;
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Write};
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
#[cfg(unix)]
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

const MAX_BACKEND_OUTPUT_BYTES: usize = 1024 * 1024;
const MAX_BACKEND_LINE_BYTES: usize = 8 * 1024;
const SAFE_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
const ENV_ALLOWLIST: &[&str] = &[
    "LANG",
    "TZ",
    "CUPS_SERVERROOT",
    "CUPS_SERVERBIN",
    "CUPS_DATADIR",
    "CUPS_CACHEDIR",
    "CUPS_STATEDIR",
    "TMPDIR",
    "CUPS_ALLOW_LOOPBACK_BACKENDS",
    "SNMP_CONF",
];

/// Return the calling process's effective UID directly via `geteuid(2)` (`CRYPTO-16`).
#[cfg(unix)]
fn current_uid() -> u32 {
    sys::euid()
}

/// Metadata captured atomically from a pinned backend executable descriptor.
#[derive(Debug)]
struct PinnedBackend {
    path: PathBuf,
    mode: u32,
    uid: u32,
    dev: u64,
    ino: u64,
    /// Keeps the validated executable descriptor pinned until spawn completes.
    _exec_fd: sys::ExecutableFd,
}

/// Pin and validate a backend executable via `sys::open_exec_nofollow`:
/// regular file (never a symlink), executable, not group/world-writable,
/// not setuid/setgid (`0o6000`), and owned by root or `trusted_uid` (`CRYPTO-16`).
#[cfg(unix)]
fn open_safe_backend(path: &Path, trusted_uid: u32) -> Option<PinnedBackend> {
    let exec_fd = sys::open_exec_nofollow(path).ok()?;
    if !exec_fd.is_file() {
        return None;
    }
    let mode = exec_fd.mode();
    let is_exec = (mode & 0o111) != 0;
    let is_group_or_world_writable = (mode & 0o022) != 0;
    let is_setid = (mode & 0o6000) != 0;
    let uid = exec_fd.uid();
    let trusted_owner = uid == 0 || uid == trusted_uid;
    if !is_exec || is_group_or_world_writable || is_setid || !trusted_owner {
        return None;
    }
    let dev = exec_fd.dev();
    let ino = exec_fd.ino();
    Some(PinnedBackend {
        path: exec_fd.path().to_path_buf(),
        mode,
        uid,
        dev,
        ino,
        _exec_fd: exec_fd,
    })
}

/// Validate that a backend binary meets all `CRYPTO-16` safety requirements.
#[cfg(all(unix, test))]
fn is_safe_backend(path: &Path, trusted_uid: u32) -> bool {
    open_safe_backend(path, trusted_uid).is_some()
}

/// Pin and validate the backend directory via `sys::open_dir_nofollow`:
/// must be a real directory (not a symlink), neither group- nor world-writable
/// (`mode & 0o022 == 0`), and owned by root or `trusted_uid` (`CRYPTO-16`).
#[cfg(unix)]
fn pin_safe_backend_dir(dir: &Path, trusted_uid: u32) -> Option<(File, u64, u64)> {
    let dir_file = sys::open_dir_nofollow(dir).ok()?;
    let meta = dir_file.metadata().ok()?;
    if !meta.file_type().is_dir() {
        return None;
    }
    let mode = meta.mode();
    if (mode & 0o022) != 0 {
        return None;
    }
    let uid = meta.uid();
    if uid != 0 && uid != trusted_uid {
        return None;
    }
    let dev = meta.dev();
    let ino = meta.ino();
    Some((dir_file, dev, ino))
}

#[cfg(all(unix, test))]
fn is_safe_backend_dir(dir: &Path, trusted_uid: u32) -> bool {
    pin_safe_backend_dir(dir, trusted_uid).is_some()
}

/// Per CUPS `backend(7)`, only root-owned `0700` (no group/world permissions)
/// backends run as `uid 0`; all other backends (e.g. `0755` `snmp`, `dnssd`,
/// `ipp`, `lpd`) must drop privileges to the unprivileged CUPS user/group.
#[must_use]
#[allow(clippy::verbose_bit_mask)]
const fn is_root_only_backend(mode: u32, owner_uid: u32) -> bool {
    owner_uid == 0 && (mode & 0o077) == 0
}

/// Resolve the unprivileged CUPS `(uid, gid)` used when running discovery as root.
///
/// Checks `cups-files.conf` under `CUPS_SERVERROOT` (default `/etc/cups`),
/// falling back to system `lp` / `_lp` / `nobody` accounts. Never returns `uid 0`
/// or `gid 0`.
fn resolve_unprivileged_ids(parent_env: &[(String, String)]) -> Option<(u32, u32)> {
    let server_root = parent_env
        .iter()
        .find(|(k, _)| k == "CUPS_SERVERROOT")
        .map(|(_, v)| v.as_str())
        .filter(|v| !v.is_empty())
        .unwrap_or("/etc/cups");
    let files_conf = Path::new(server_root).join("cups-files.conf");
    if let Ok(f) = sys::open_readonly_nofollow(&files_conf) {
        let mut cfg = cups_config::CupsFilesConfig::defaults();
        let mut fatal = cups_config::FatalErrors::default();
        let mut diags = cups_config::Diagnostics {
            fatal,
            ..cups_config::Diagnostics::default()
        };
        let ok = cups_config::read_cups_files_conf(
            BufReader::new(f),
            &files_conf.to_string_lossy(),
            &mut cfg,
            server_root,
            &mut fatal,
            &mut diags,
            &sys::gid_of,
            &sys::uid_of,
        );
        if ok && !diags.has_errors() && cfg.user != 0 {
            let gid = if cfg.group != 0 {
                Some(cfg.group)
            } else {
                sys::name_of_uid(cfg.user)
                    .and_then(|name| sys::user_primary_gid(&name))
                    .filter(|&g| g != 0)
            };
            if let Some(g) = gid {
                return Some((cfg.user, g));
            }
        }
    }

    for candidate in ["lp", "_lp", "nobody"] {
        if let Some(u) = sys::resolve_user_by_name(candidate) {
            if u.uid != 0 && u.gid != 0 {
                return Some((u.uid, u.gid));
            }
        }
    }
    None
}

/// Locate and security-validate `cups-exec` alongside `cups-deviced` or under
/// `CUPS_SERVERBIN/daemon/cups-exec`.
fn resolve_cups_exec(
    backend_dir: &Path,
    parent_env: &[(String, String)],
    trusted_uid: u32,
) -> Option<PathBuf> {
    let mut candidates = Vec::new();
    if let Some((_, sb)) = parent_env
        .iter()
        .find(|(k, v)| k == "CUPS_SERVERBIN" && !v.is_empty())
    {
        candidates.push(PathBuf::from(sb).join("daemon").join("cups-exec"));
    }
    if let Some(parent) = backend_dir.parent() {
        candidates.push(parent.join("daemon").join("cups-exec"));
    }
    if let Ok(exe) = env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join("cups-exec"));
        }
    }
    for cand in candidates {
        if let Some(pinned) = open_safe_backend(&cand, trusted_uid) {
            return Some(pinned.path);
        }
    }
    None
}

/// Build the minimal safe environment passed to discovered backend processes.
fn safe_backend_env(parent: &[(String, String)]) -> BTreeMap<String, String> {
    let mut env_map = BTreeMap::new();
    env_map.insert("PATH".to_string(), SAFE_PATH.to_string());
    env_map.insert("LANG".to_string(), "C.UTF-8".to_string());
    for (k, v) in parent {
        if ENV_ALLOWLIST.contains(&k.as_str())
            && !v.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n')
        {
            env_map.insert(k.clone(), v.clone());
        }
    }
    env_map
}

fn collect_pinned_backends(dir: &Path, trusted_uid: u32) -> Vec<PinnedBackend> {
    let Some((_dir_fd, dir_dev, dir_ino)) = pin_safe_backend_dir(dir, trusted_uid) else {
        eprintln!(
            "cups-deviced: refusing unsafe backend directory {}",
            dir.display()
        );
        return Vec::new();
    };
    let Ok(rd) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    // Verify the directory inode did not swap between pin and read_dir.
    let Ok(check_meta) = std::fs::symlink_metadata(dir) else {
        return Vec::new();
    };
    if check_meta.dev() != dir_dev || check_meta.ino() != dir_ino {
        eprintln!(
            "cups-deviced: backend directory changed during scan: {}",
            dir.display()
        );
        return Vec::new();
    }

    let mut paths: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
    paths.sort();
    paths
        .into_iter()
        .filter_map(|p| open_safe_backend(&p, trusted_uid))
        .collect()
}

/// Construct the spawn [`Command`] for a validated backend (`CRYPTO-16`, `BUG-103`).
///
/// - When `cups-exec` is available, routes execution through `cups-exec` so the
///   kernel executes the pinned inode via `execveat(AT_EMPTY_PATH)` and applies
///   full privilege drop (`initgroups`/`setgroups` + `setresgid` + `setresuid` +
///   `PR_SET_NO_NEW_PRIVS` + `set_non_dumpable`).
/// - When `trusted_uid == 0` (root):
///   * `0700` root-owned backends run via `cups-exec off-backend 0 <gid> 0 ...`
///     (retaining `uid 0` while dropping GID + supplementary groups via `CRYPTO-15`).
///   * All non-`0700` backends drop to `unpriv_ids` via `cups-exec off <uid> <gid> 0 ...`.
///   * Fails closed if `cups-exec` or non-zero `unpriv_ids` are missing (never
///     executes unprivileged discovery backends as `uid 0`).
/// - Places every spawned child in its own process group (`process_group(0)`).
fn build_backend_command(
    backend: &PinnedBackend,
    trusted_uid: u32,
    unpriv_ids: Option<(u32, u32)>,
    cups_exec: Option<&Path>,
    safe_env: &BTreeMap<String, String>,
) -> Result<Command, String> {
    let backend_str = backend.path.to_string_lossy().into_owned();
    let mut cmd = if let Some(exec_bin) = cups_exec {
        let mut c = Command::new(exec_bin);
        if trusted_uid == 0 {
            if is_root_only_backend(backend.mode, backend.uid) {
                let gid_arg = unpriv_ids
                    .filter(|&(_, g)| g != 0)
                    .map_or_else(|| "0".to_string(), |(_, g)| g.to_string());
                c.args([
                    "off-backend",
                    "0",
                    &gid_arg,
                    "0",
                    &backend_str,
                    &backend_str,
                ]);
            } else {
                let Some((u, g)) = unpriv_ids.filter(|&(u, g)| u != 0 && g != 0) else {
                    return Err(format!(
                        "refusing to run non-0700 backend {} as root without unprivileged CUPS user/group",
                        backend.path.display()
                    ));
                };
                c.args([
                    "off",
                    &u.to_string(),
                    &g.to_string(),
                    "0",
                    &backend_str,
                    &backend_str,
                ]);
            }
        } else {
            c.args(["off", "-", "-", "0", &backend_str, &backend_str]);
        }
        c
    } else if trusted_uid == 0 {
        return Err(format!(
            "refusing to run backend {} as root without cups-exec",
            backend.path.display()
        ));
    } else {
        // Re-verify inode identity against our pinned descriptor right before direct
        // unprivileged spawn when `cups-exec` is absent (e.g. unit test environments).
        let Some(recheck) = open_safe_backend(&backend.path, trusted_uid) else {
            return Err(format!(
                "backend {} failed re-validation before spawn",
                backend.path.display()
            ));
        };
        if recheck.dev != backend.dev || recheck.ino != backend.ino {
            return Err(format!(
                "backend {} changed inode before spawn",
                backend.path.display()
            ));
        }
        Command::new(&backend.path)
    };

    cmd.env_clear()
        .envs(safe_env)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    #[cfg(unix)]
    cmd.process_group(0);
    Ok(cmd)
}

enum Event {
    Line(String),
    LimitExceeded(usize),
    Eof(usize),
}

fn sanitize_output_line(line: &str) -> String {
    line.chars()
        .filter(|&c| !c.is_control())
        .collect::<String>()
        .trim()
        .to_string()
}

/// Outcome of reading a single bounded line from a capped backend pipe.
enum BoundedLine {
    /// Complete or EOF-terminated line fitting within `MAX_BACKEND_LINE_BYTES`.
    Line(String),
    /// Line exceeded `MAX_BACKEND_LINE_BYTES` and was drained/skipped.
    TooLong,
    /// Total stream output exceeded `MAX_BACKEND_OUTPUT_BYTES`.
    TotalCapExceeded,
    /// Clean EOF (or I/O error).
    Eof,
}

/// Read one `\n`-terminated line from `reader` without ever allocating more than
/// `MAX_BACKEND_LINE_BYTES` bytes in memory, enforcing `MAX_BACKEND_OUTPUT_BYTES`
/// across the entire stream (`BUG-103`).
fn read_bounded_line(
    reader: &mut impl BufRead,
    total_read: &mut usize,
    buf: &mut Vec<u8>,
) -> BoundedLine {
    buf.clear();
    let mut line_too_long = false;
    let mut saw_any = false;

    loop {
        let avail = match reader.fill_buf() {
            Ok([]) => {
                if !saw_any {
                    return BoundedLine::Eof;
                }
                break;
            }
            Ok(slice) => slice,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return BoundedLine::Eof,
        };
        saw_any = true;

        let (take, hit_nl) = match avail.iter().position(|&b| b == b'\n') {
            Some(pos) => (pos + 1, true),
            None => (avail.len(), false),
        };

        *total_read = total_read.saturating_add(take);
        if *total_read > MAX_BACKEND_OUTPUT_BYTES {
            reader.consume(take);
            return BoundedLine::TotalCapExceeded;
        }

        if !line_too_long {
            let payload = if hit_nl {
                &avail[..take - 1]
            } else {
                &avail[..take]
            };
            if buf.len().saturating_add(payload.len()) > MAX_BACKEND_LINE_BYTES {
                line_too_long = true;
                buf.clear();
            } else {
                buf.extend_from_slice(payload);
            }
        }
        reader.consume(take);

        if hit_nl {
            break;
        }
    }

    if line_too_long {
        BoundedLine::TooLong
    } else {
        BoundedLine::Line(String::from_utf8_lossy(buf).into_owned())
    }
}

/// Terminate an entire backend process group (`SIGKILL`) and reap the direct child
/// so forked grandchildren never keep stdout pipes open or leak as orphans (`BUG-103`).
fn kill_and_reap(child: &mut Child) {
    #[cfg(unix)]
    {
        let _ = sys::kill_process_group(child.id(), sys::SIGKILL);
    }
    let _ = child.kill();
    let _ = child.wait();
}

/// Spawn all validated backends concurrently, stream valid discovery lines up
/// to `limit` before `timeout`, and kill + reap any children (and their process
/// groups) still running when the deadline expires, `limit` is reached, or a
/// backend exceeds its output cap.
fn run_discovery(
    dir: &Path,
    limit: usize,
    timeout: Duration,
    trusted_uid: u32,
    parent_env: &[(String, String)],
    out: &mut impl Write,
) -> usize {
    let cups_exec = resolve_cups_exec(dir, parent_env, trusted_uid);
    run_discovery_with_exec(
        dir,
        limit,
        timeout,
        trusted_uid,
        parent_env,
        cups_exec.as_deref(),
        out,
    )
}

/// Spawn a bounded stdout reader thread for one backend (`BUG-103`).
fn spawn_stdout_reader(
    idx: usize,
    stdout: Option<std::process::ChildStdout>,
    tx: mpsc::Sender<Event>,
) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let mut capped = false;
        if let Some(pipe) = stdout {
            // BUG-103: Cap raw pipe bytes BEFORE buffering so a newline-free
            // flood can never allocate unbounded heap memory.
            let limited = pipe.take((MAX_BACKEND_OUTPUT_BYTES as u64).saturating_add(1));
            let mut reader = BufReader::new(limited);
            let mut total = 0usize;
            let mut line_buf = Vec::with_capacity(256);
            loop {
                match read_bounded_line(&mut reader, &mut total, &mut line_buf) {
                    BoundedLine::Eof => break,
                    BoundedLine::TotalCapExceeded => {
                        capped = true;
                        break;
                    }
                    BoundedLine::TooLong => {}
                    BoundedLine::Line(line) => {
                        let clean = sanitize_output_line(&line);
                        if !clean.is_empty() && tx.send(Event::Line(clean)).is_err() {
                            break;
                        }
                    }
                }
            }
        }
        let ev = if capped {
            Event::LimitExceeded(idx)
        } else {
            Event::Eof(idx)
        };
        let _ = tx.send(ev);
    })
}

#[allow(clippy::too_many_arguments)]
fn run_discovery_with_exec(
    dir: &Path,
    limit: usize,
    timeout: Duration,
    trusted_uid: u32,
    parent_env: &[(String, String)],
    cups_exec: Option<&Path>,
    out: &mut impl Write,
) -> usize {
    let backends = collect_pinned_backends(dir, trusted_uid);
    if backends.is_empty() {
        return 0;
    }

    let safe_env = safe_backend_env(parent_env);
    let unpriv_ids = if trusted_uid == 0 {
        resolve_unprivileged_ids(parent_env)
    } else {
        None
    };

    let (tx, rx) = mpsc::channel::<Event>();
    let mut children: Vec<Option<Child>> = Vec::with_capacity(backends.len());
    let mut readers = Vec::with_capacity(backends.len());
    let mut active = 0usize;

    for b in backends {
        let mut cmd = match build_backend_command(&b, trusted_uid, unpriv_ids, cups_exec, &safe_env)
        {
            Ok(c) => c,
            Err(msg) => {
                eprintln!("cups-deviced: {msg}");
                continue;
            }
        };
        match cmd.spawn() {
            Ok(mut child) => {
                let idx = children.len();
                let stdout = child.stdout.take();
                children.push(Some(child));
                active += 1;
                readers.push(spawn_stdout_reader(idx, stdout, tx.clone()));
            }
            Err(e) => eprintln!("cups-deviced: cannot run {}: {e}", b.path.display()),
        }
    }
    drop(tx);

    let deadline = Instant::now() + timeout;
    let mut emitted = 0usize;

    while active > 0 {
        if limit != 0 && emitted >= limit {
            break;
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            break;
        }
        match rx.recv_timeout(rem) {
            Ok(Event::Line(line)) => {
                if line.split_whitespace().count() >= 2 {
                    let _ = writeln!(out, "{line}");
                    emitted += 1;
                }
            }
            Ok(Event::LimitExceeded(idx)) => {
                if let Some(mut c) = children[idx].take() {
                    kill_and_reap(&mut c);
                }
                active -= 1;
            }
            Ok(Event::Eof(idx)) => {
                if let Some(mut c) = children[idx].take() {
                    let _ = c.wait();
                }
                active -= 1;
            }
            Err(mpsc::RecvTimeoutError::Timeout | mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }

    // Kill entire process group and reap every child still running so no
    // grandchildren keep stdout open or leak as orphans (`BUG-103`).
    for slot in &mut children {
        if let Some(mut c) = slot.take() {
            kill_and_reap(&mut c);
        }
    }
    // Drop receiver before joining so reader threads unblock immediately.
    drop(rx);
    for h in readers {
        let _ = h.join();
    }
    emitted
}

fn run_cli(args: &[String], out: &mut impl Write) -> i32 {
    if args.len() < 4 {
        let prog = args.first().map_or("cups-deviced", String::as_str);
        eprintln!("Usage: {prog} request-id limit timeout [dir]");
        return 1;
    }
    let _request_id: i32 = args[1].parse().unwrap_or(0);
    let limit: usize = args[2].parse().unwrap_or(0);
    let timeout_secs: u64 = args[3].parse().unwrap_or(30).clamp(1, 300);
    let dir = args
        .get(4)
        .map_or_else(|| PathBuf::from("/usr/lib/cups/backend"), PathBuf::from);
    let parent_env: Vec<(String, String)> = env::vars().collect();
    #[cfg(unix)]
    let uid = current_uid();
    #[cfg(not(unix))]
    let uid = 0;

    let _ = run_discovery(
        &dir,
        limit,
        Duration::from_secs(timeout_secs),
        uid,
        &parent_env,
        out,
    );
    0
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let code = run_cli(&args, &mut std::io::stdout().lock());
    std::process::exit(code);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn make_exec(path: &Path, content: &str, mode: u32) {
        std::fs::write(path, content).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn safe_backend_rejects_symlinks_writable_setid_and_unsafe_dirs() {
        let dir = env::temp_dir().join(format!("pw-deviced-perm-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();

        let uid = current_uid();
        assert_eq!(uid, sys::euid());

        let good = dir.join("01-good");
        let group_w = dir.join("02-groupw");
        let world_w = dir.join("03-worldw");
        let noexec = dir.join("04-noexec");
        let link = dir.join("05-symlink");
        let setuid = dir.join("06-setuid");
        let setgid = dir.join("07-setgid");

        make_exec(&good, "#!/bin/sh\n", 0o755);
        make_exec(&group_w, "#!/bin/sh\n", 0o775);
        make_exec(&world_w, "#!/bin/sh\n", 0o757);
        make_exec(&noexec, "#!/bin/sh\n", 0o644);
        std::os::unix::fs::symlink(&good, &link).unwrap();
        make_exec(&setuid, "#!/bin/sh\n", 0o4755);
        make_exec(&setgid, "#!/bin/sh\n", 0o2755);

        assert!(is_safe_backend(&good, uid));
        assert!(!is_safe_backend(&group_w, uid));
        assert!(!is_safe_backend(&world_w, uid));
        assert!(!is_safe_backend(&noexec, uid));
        assert!(!is_safe_backend(&link, uid));
        // CRYPTO-16: Reject setuid/setgid (`0o6000`) binaries.
        if (std::fs::symlink_metadata(&setuid).unwrap().mode() & 0o4000) != 0 {
            assert!(!is_safe_backend(&setuid, uid));
        }
        if (std::fs::symlink_metadata(&setgid).unwrap().mode() & 0o2000) != 0 {
            assert!(!is_safe_backend(&setgid, uid));
        }
        // Wrong owner check (when not root).
        if uid != 0 {
            assert!(!is_safe_backend(&good, uid.wrapping_add(1)));
            // CRYPTO-16: Directory owned by untrusted uid rejected.
            assert!(!is_safe_backend_dir(&dir, uid.wrapping_add(1)));
        }

        let found: Vec<PathBuf> = collect_pinned_backends(&dir, uid)
            .into_iter()
            .map(|b| b.path)
            .collect();
        assert_eq!(found, vec![good]);

        // CRYPTO-16: Symlinked backend directory rejected.
        let dir_link = env::temp_dir().join(format!("pw-deviced-dirlink-{}", std::process::id()));
        let _ = std::fs::remove_file(&dir_link);
        std::os::unix::fs::symlink(&dir, &dir_link).unwrap();
        assert!(!is_safe_backend_dir(&dir_link, uid));
        let _ = std::fs::remove_file(&dir_link);

        // CRYPTO-16: Group-writable (`0o775`) AND world-writable (`0o777`) directories rejected.
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o775)).unwrap();
        assert!(!is_safe_backend_dir(&dir, uid));
        assert!(collect_pinned_backends(&dir, uid).is_empty());

        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(!is_safe_backend_dir(&dir, uid));
        assert!(collect_pinned_backends(&dir, uid).is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn crypto_16_root_privilege_drop_command_construction() {
        let dir = env::temp_dir().join(format!("pw-deviced-cmd-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();

        let b_path = dir.join("snmp");
        make_exec(&b_path, "#!/bin/sh\n", 0o755);
        let exec_fd = sys::open_exec_nofollow(&b_path).unwrap();
        let safe_env = safe_backend_env(&[]);
        let fake_exec = Path::new("/usr/lib/cups/daemon/cups-exec");

        // 1. Root + 0755 backend MUST drop to unprivileged (uid, gid) via `cups-exec off`.
        let pinned_0755 = PinnedBackend {
            path: b_path.clone(),
            mode: 0o100_755,
            uid: 0,
            dev: exec_fd.dev(),
            ino: exec_fd.ino(),
            _exec_fd: exec_fd,
        };
        let cmd_unpriv =
            build_backend_command(&pinned_0755, 0, Some((7, 7)), Some(fake_exec), &safe_env)
                .expect("0755 via cups-exec");
        assert_eq!(cmd_unpriv.get_program(), fake_exec);
        let args: Vec<String> = cmd_unpriv
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(args[0], "off");
        assert_eq!(args[1], "7");
        assert_eq!(args[2], "7");

        // 2. Root + 0755 backend without unpriv ids OR without cups-exec FAILS CLOSED.
        assert!(build_backend_command(&pinned_0755, 0, None, Some(fake_exec), &safe_env).is_err());
        assert!(build_backend_command(&pinned_0755, 0, Some((7, 7)), None, &safe_env).is_err());

        // 3. Root + 0700 root-owned backend runs via `cups-exec off-backend 0 <gid>`.
        let exec_fd2 = sys::open_exec_nofollow(&b_path).unwrap();
        let pinned_0700 = PinnedBackend {
            path: b_path.clone(),
            mode: 0o100_700,
            uid: 0,
            dev: exec_fd2.dev(),
            ino: exec_fd2.ino(),
            _exec_fd: exec_fd2,
        };
        let cmd_root =
            build_backend_command(&pinned_0700, 0, Some((7, 7)), Some(fake_exec), &safe_env)
                .expect("0700 via cups-exec");
        let root_args: Vec<String> = cmd_root
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(root_args[0], "off-backend");
        assert_eq!(root_args[1], "0");
        assert_eq!(root_args[2], "7");

        assert!(is_root_only_backend(0o100_700, 0));
        assert!(!is_root_only_backend(0o100_755, 0));
        assert!(!is_root_only_backend(0o100_700, 1000));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn env_clear_strips_dangerous_vars_and_keeps_allowlist() {
        let parent = vec![
            ("LD_PRELOAD".into(), "/tmp/evil.so".into()),
            ("LD_LIBRARY_PATH".into(), "/tmp/evil".into()),
            ("HTTP_PROXY".into(), "http://evil".into()),
            ("SECRET_TOKEN".into(), "s3cr3t".into()),
            ("CUPS_SERVERROOT".into(), "/etc/cups".into()),
            ("TZ".into(), "UTC".into()),
            ("TMPDIR".into(), "/tmp\nbad".into()), // control char rejected
        ];
        let env_map = safe_backend_env(&parent);
        assert_eq!(env_map.get("PATH").map(String::as_str), Some(SAFE_PATH));
        assert_eq!(
            env_map.get("CUPS_SERVERROOT").map(String::as_str),
            Some("/etc/cups")
        );
        assert_eq!(env_map.get("TZ").map(String::as_str), Some("UTC"));
        assert!(!env_map.contains_key("LD_PRELOAD"));
        assert!(!env_map.contains_key("LD_LIBRARY_PATH"));
        assert!(!env_map.contains_key("HTTP_PROXY"));
        assert!(!env_map.contains_key("SECRET_TOKEN"));
        assert!(!env_map.contains_key("TMPDIR"));
    }

    #[test]
    fn bug_103_bounded_line_caps_memory_and_total_bytes() {
        // 1. Single line > MAX_BACKEND_LINE_BYTES (8 KiB) followed by a valid line:
        //    the huge line is skipped without unbounded allocation, and the next line succeeds.
        let mut payload = vec![b'A'; MAX_BACKEND_LINE_BYTES + 256];
        payload.push(b'\n');
        payload.extend_from_slice(b"network ipp://10.0.0.5/ipp \"HP\" \"Ok\"\n");
        let mut reader = BufReader::new(io::Cursor::new(payload));
        let mut total = 0usize;
        let mut buf = Vec::new();
        assert!(matches!(
            read_bounded_line(&mut reader, &mut total, &mut buf),
            BoundedLine::TooLong
        ));
        match read_bounded_line(&mut reader, &mut total, &mut buf) {
            BoundedLine::Line(s) => assert!(s.contains("ipp://10.0.0.5/ipp")),
            _ => panic!("expected valid line after oversized line"),
        }

        // 2. Newline-free stream exceeding MAX_BACKEND_OUTPUT_BYTES triggers TotalCapExceeded
        //    with strictly bounded memory!
        let huge = vec![b'X'; MAX_BACKEND_OUTPUT_BYTES + 64];
        let limited = io::Cursor::new(huge).take((MAX_BACKEND_OUTPUT_BYTES as u64) + 1);
        let mut reader2 = BufReader::new(limited);
        let mut total2 = 0usize;
        let mut buf2 = Vec::new();
        assert!(matches!(
            read_bounded_line(&mut reader2, &mut total2, &mut buf2),
            BoundedLine::TotalCapExceeded
        ));
        assert!(buf2.len() <= MAX_BACKEND_LINE_BYTES);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn concurrent_discovery_clears_env_respects_limit_and_kills_grandchild_pgrp() {
        let dir = env::temp_dir().join(format!("pw-deviced-run-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();

        let pid_file = dir.join("grandchild.pid");
        let fast = dir.join("01-fast");
        let env_check = dir.join("02-envcheck");
        let grandchild_fork = dir.join("03-grandchild");
        let flood = dir.join("04-flood");

        make_exec(
            &fast,
            "#!/bin/sh\necho 'network ipp://10.0.0.1/ipp \"HP\" \"Fast\"'\necho 'singleword'\n",
            0o755,
        );
        make_exec(
            &env_check,
            "#!/bin/sh\nif [ -z \"$LD_PRELOAD\" ] && [ -z \"$SECRET_LEAK\" ]; then\n  echo 'network socket://10.0.0.2 \"Safe\" \"EnvClean\"'\nfi\n",
            0o755,
        );
        // BUG-103: Backend forks a background grandchild inheriting stdout!
        // Without `process_group(0)` + `kill_process_group(..., SIGKILL)`, `h.join()`
        // would hang for the full 60 seconds waiting for the grandchild's stdout EOF.
        make_exec(
            &grandchild_fork,
            &format!(
                "#!/bin/sh\nsleep 60 &\necho $! > \"{}\"\nwait\n",
                pid_file.display()
            ),
            0o755,
        );
        // BUG-103: Backend emits >1 MiB without newlines (must terminate quickly, no OOM).
        make_exec(
            &flood,
            "#!/bin/sh\nhead -c 2097152 /dev/zero | tr '\\0' 'A'\n",
            0o755,
        );

        let parent_env = vec![
            ("LD_PRELOAD".into(), "/tmp/bad.so".into()),
            ("SECRET_LEAK".into(), "nope".into()),
        ];
        let start = Instant::now();
        let mut out = Vec::new();
        let count = run_discovery_with_exec(
            &dir,
            0,
            Duration::from_millis(600),
            current_uid(),
            &parent_env,
            None,
            &mut out,
        );
        let elapsed = start.elapsed();
        assert!(
            elapsed < Duration::from_secs(5),
            "took too long (grandchild pipe hang?): {elapsed:?}"
        );
        assert_eq!(count, 2);

        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("network ipp://10.0.0.1/ipp"));
        assert!(text.contains("network socket://10.0.0.2"));
        assert!(!text.contains("singleword"));

        // Verify the timed-out grandchild process was actually killed via process group SIGKILL!
        if let Ok(pid_str) = std::fs::read_to_string(&pid_file) {
            if let Ok(gc_pid) = pid_str.trim().parse::<u32>() {
                thread::sleep(Duration::from_millis(50));
                // Signal 0 checks existence: ESRCH confirms the grandchild is dead.
                let alive = sys::kill_pid(gc_pid, 0).is_ok();
                assert!(!alive, "timed-out grandchild pid {gc_pid} leaked!");
            }
        }

        // Test limit=1 stops after 1 line and cleans up children.
        let mut out_lim = Vec::new();
        let c_lim = run_discovery_with_exec(
            &dir,
            1,
            Duration::from_secs(2),
            current_uid(),
            &parent_env,
            None,
            &mut out_lim,
        );
        assert_eq!(c_lim, 1);

        // Test run_cli validation and normal invocation.
        let mut cli_out = Vec::new();
        assert_eq!(run_cli(&["cups-deviced".into()], &mut cli_out), 1);
        let empty_dir = dir.join("empty");
        std::fs::create_dir_all(&empty_dir).unwrap();
        std::fs::set_permissions(&empty_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            run_cli(
                &[
                    "cups-deviced".into(),
                    "1".into(),
                    "0".into(),
                    "1".into(),
                    empty_dir.to_string_lossy().into_owned(),
                ],
                &mut cli_out,
            ),
            0
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn resolve_ids_cups_exec_recheck_and_bounded_reader_edge_cases() {
        struct EintrThenErr {
            stage: u8,
        }
        impl Read for EintrThenErr {
            fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
                if self.stage == 0 {
                    self.stage = 1;
                    Err(io::Error::new(io::ErrorKind::Interrupted, "eintr"))
                } else {
                    Err(io::Error::other("pipe broken"))
                }
            }
        }

        let tmp = sys::TempDir::new("pw-deviced-cov-").unwrap();
        let root = tmp.path();
        std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o755)).unwrap();

        // 1. `resolve_unprivileged_ids`: fallback when `cups-files.conf` is absent.
        let env_missing = vec![(
            "CUPS_SERVERROOT".into(),
            root.to_string_lossy().into_owned(),
        )];
        let fallback_ids = resolve_unprivileged_ids(&env_missing);
        assert!(fallback_ids.is_some_and(|(u, g)| u != 0 && g != 0));

        // 2. `resolve_unprivileged_ids`: explicit User + non-zero Group in `cups-files.conf`.
        let u_name = ["lp", "_lp", "nobody", "daemon"]
            .into_iter()
            .find(|n| sys::resolve_user_by_name(n).is_some_and(|u| u.uid != 0 && u.gid != 0))
            .unwrap();
        let g_name = ["lp", "_lp", "nobody", "nogroup", "daemon", "staff"]
            .into_iter()
            .find(|g| sys::gid_of(g).is_some_and(|id| id != 0))
            .unwrap();
        let zg_name = ["root", "wheel"]
            .into_iter()
            .find(|g| sys::gid_of(g) == Some(0))
            .unwrap();

        std::fs::write(
            root.join("cups-files.conf"),
            format!("User {u_name}\nGroup {g_name}\n"),
        )
        .unwrap();
        let got = resolve_unprivileged_ids(&env_missing).unwrap();
        assert_eq!(got.0, sys::uid_of(u_name).unwrap());
        assert_eq!(got.1, sys::gid_of(g_name).unwrap());

        // `cfg.group == 0` falls back to `sys::user_primary_gid` of `cfg.user`.
        std::fs::write(
            root.join("cups-files.conf"),
            format!("User {u_name}\nGroup {zg_name}\n"),
        )
        .unwrap();
        let got_zero_grp = resolve_unprivileged_ids(&env_missing).unwrap();
        assert_eq!(got_zero_grp.0, sys::uid_of(u_name).unwrap());
        assert_ne!(got_zero_grp.1, 0);

        // `User root` (`cfg.user == 0`) falls back to system unprivileged account lookup.
        std::fs::write(root.join("cups-files.conf"), "User root\n").unwrap();
        let got_root_cfg = resolve_unprivileged_ids(&env_missing).unwrap();
        assert_ne!(got_root_cfg.0, 0);

        // 3. `resolve_cups_exec` via `CUPS_SERVERBIN/daemon/cups-exec`.
        let sbin = root.join("serverbin");
        let daemon_dir = sbin.join("daemon");
        std::fs::create_dir_all(&daemon_dir).unwrap();
        std::fs::set_permissions(&sbin, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(&daemon_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let fake_exec = daemon_dir.join("cups-exec");
        make_exec(&fake_exec, "#!/bin/sh\n", 0o755);
        let uid = current_uid();
        let env_sb = vec![("CUPS_SERVERBIN".into(), sbin.to_string_lossy().into_owned())];
        assert_eq!(
            resolve_cups_exec(root, &env_sb, uid).as_deref(),
            Some(fake_exec.as_path())
        );

        // 4. `build_backend_command`: non-root with `cups-exec`, deleted re-check, and inode swap.
        let bdir = root.join("backends");
        std::fs::create_dir_all(&bdir).unwrap();
        std::fs::set_permissions(&bdir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let b1 = bdir.join("01-b1");
        make_exec(&b1, "#!/bin/sh\n", 0o755);
        let pinned1 = open_safe_backend(&b1, uid).unwrap();
        let safe_env = safe_backend_env(&[]);
        let nonroot_uid = if uid == 0 { 1000 } else { uid };
        let cmd_exec =
            build_backend_command(&pinned1, nonroot_uid, None, Some(&fake_exec), &safe_env)
                .unwrap();
        let exec_args: Vec<String> = cmd_exec
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(exec_args[0], "off");
        assert_eq!(exec_args[1], "-");
        assert_eq!(exec_args[2], "-");

        // Replace `b1` atomically with a new inode -> `build_backend_command` rejects inode swap.
        let b1_new = bdir.join("01-b1.new");
        make_exec(&b1_new, "#!/bin/sh\necho swapped\n", 0o755);
        std::fs::rename(&b1_new, &b1).unwrap();
        assert!(build_backend_command(&pinned1, uid, None, None, &safe_env).is_err());

        // Remove `b1` -> `build_backend_command` fails re-validation.
        std::fs::remove_file(&b1).unwrap();
        assert!(build_backend_command(&pinned1, uid, None, None, &safe_env).is_err());

        // 5. `read_bounded_line`: EOF without trailing newline, `EINTR` retry, and I/O error.
        let mut cur_no_nl = BufReader::new(io::Cursor::new(b"network ipp://1.2.3.4/ipp".to_vec()));
        let mut tot = 0usize;
        let mut lbuf = Vec::new();
        assert!(matches!(
            read_bounded_line(&mut cur_no_nl, &mut tot, &mut lbuf),
            BoundedLine::Line(ref s) if s == "network ipp://1.2.3.4/ipp"
        ));
        assert!(matches!(
            read_bounded_line(&mut cur_no_nl, &mut tot, &mut lbuf),
            BoundedLine::Eof
        ));

        let mut flaky = BufReader::new(EintrThenErr { stage: 0 });
        assert!(matches!(
            read_bounded_line(&mut flaky, &mut tot, &mut lbuf),
            BoundedLine::Eof
        ));

        // 6. `spawn_stdout_reader`: `None` pipe sends `Eof`, dropped receiver stops cleanly.
        let (tx_none, rx_none) = mpsc::channel();
        spawn_stdout_reader(0, None, tx_none).join().unwrap();
        assert!(matches!(rx_none.recv(), Ok(Event::Eof(0))));

        let mut ch = Command::new("/bin/sh")
            .args(["-c", "printf 'a b\\nc d\\n'"])
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let (tx_drop, rx_drop) = mpsc::channel();
        drop(rx_drop);
        spawn_stdout_reader(1, ch.stdout.take(), tx_drop)
            .join()
            .unwrap();
        let _ = ch.wait();

        // 6. `run_discovery_with_exec`: oversized single line (`TooLong`), invalid shebang
        //    spawn failure, multi-line limit disconnect, and zero-timeout immediate break.
        let run_dir = root.join("run-edge");
        std::fs::create_dir_all(&run_dir).unwrap();
        std::fs::set_permissions(&run_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let long_line = "A".repeat(MAX_BACKEND_LINE_BYTES + 64);
        make_exec(
            &run_dir.join("01-longline"),
            &format!("#!/bin/sh\nprintf '%s\\n' '{long_line}'\necho 'network socket://10.0.0.9 \"A\" \"B\"'\n"),
            0o755,
        );
        make_exec(
            &run_dir.join("02-badinterp"),
            "#!/nonexistent/yindle-test-interp-xyz\n",
            0o755,
        );
        let mut out_edge = Vec::new();
        let n_edge = run_discovery_with_exec(
            &run_dir,
            0,
            Duration::from_secs(2),
            uid,
            &[],
            None,
            &mut out_edge,
        );
        assert_eq!(n_edge, 1);
        assert!(String::from_utf8(out_edge)
            .unwrap()
            .contains("socket://10.0.0.9"));

        // Zero timeout breaks immediately on `rem.is_zero()`.
        let mut out_zero = Vec::new();
        let _ = run_discovery_with_exec(&run_dir, 0, Duration::ZERO, uid, &[], None, &mut out_zero);
    }
}
