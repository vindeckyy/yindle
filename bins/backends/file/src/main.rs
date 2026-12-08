//! `file` backend — writes the job to `file:///path` (`backend/file.c`-
//! equivalent).
//!
//! Security hardening:
//!  * Enforces `FileDevice` policy and path allowlist patterns (`CUPS_FILE_DEVICE_PATTERN`,
//!    `CUPS_FILE_DEVICE`, and `$CUPS_SERVERROOT/cups-files.conf`; fails closed by
//!    default and never lets `CUPS_FILE_DEVICE=yes` weaken a stricter
//!    `cups-files.conf` rule).
//!  * Rejects relative paths, control characters, NUL bytes, and `..` path
//!    traversal components; matches the resolved parent + target path against
//!    configured `FileDevice` patterns.
//!  * Opens targets with `O_NOFOLLOW` and `truncate(true)` (mode `0600`) so
//!    jobs overwrite cleanly instead of appending and symlinks are never
//!    followed.
//!  * Verifies via `fstat` that the opened target is a regular file or `/dev/null`.

use backend_common as bc;
use std::env;
use std::fs::{File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};

/// Effective `FileDevice` policy (LEG-04).
#[derive(Debug, Clone, PartialEq, Eq)]
enum FileDevicePolicy {
    /// `FileDevice No` / unconfigured — fail closed.
    Disabled,
    /// Allowed when every pattern in the list matches the resolved target path
    /// (empty list means unrestricted `FileDevice Yes`).
    Allow(Vec<String>),
}

impl FileDevicePolicy {
    fn is_enabled(&self) -> bool {
        !matches!(self, Self::Disabled)
    }

    fn allows_path(&self, path: &str) -> bool {
        match self {
            Self::Disabled => false,
            Self::Allow(patterns) => patterns.iter().all(|pat| pattern_matches(pat, path)),
        }
    }
}

fn parse_file_device_value(val: &str) -> FileDevicePolicy {
    let v = val.trim();
    if let Some(b) = bc::parse_env_bool(Some(v)) {
        return if b {
            FileDevicePolicy::Allow(Vec::new())
        } else {
            FileDevicePolicy::Disabled
        };
    }
    if v == ".*" {
        return FileDevicePolicy::Allow(Vec::new());
    }
    if v.starts_with('^') || v.starts_with('/') {
        return FileDevicePolicy::Allow(vec![v.to_string()]);
    }
    FileDevicePolicy::Disabled
}

fn read_conf_policy(server_root: &Path) -> Option<FileDevicePolicy> {
    let conf = server_root.join("cups-files.conf");
    let text = std::fs::read_to_string(conf).ok()?;
    let mut policy = FileDevicePolicy::Disabled;
    for raw in text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        let mut parts = line.split_whitespace();
        if let Some(key) = parts.next() {
            if key.eq_ignore_ascii_case("FileDevice") {
                policy = parts
                    .next()
                    .map_or(FileDevicePolicy::Disabled, parse_file_device_value);
            }
        }
    }
    Some(policy)
}

/// Resolve effective `FileDevice` policy from `CUPS_FILE_DEVICE`,
/// `CUPS_FILE_DEVICE_PATTERN`, and `$CUPS_SERVERROOT/cups-files.conf` (LEG-04).
///
/// Fail-closed intersection rules:
///  * Explicit `CUPS_FILE_DEVICE=no|false|0|off` always disables `file://`.
///  * When `cups-files.conf` is readable, its `FileDevice No` or narrower
///    pattern can never be widened by `CUPS_FILE_DEVICE=yes`.
///  * Any `CUPS_FILE_DEVICE_PATTERN` (or pattern in `CUPS_FILE_DEVICE`) is
///    enforced against the resolved target path.
fn resolve_policy(
    env_val: Option<&str>,
    env_pattern: Option<&str>,
    server_root: Option<&Path>,
) -> FileDevicePolicy {
    let env_pol = env_val.map(parse_file_device_value);
    if matches!(env_pol, Some(FileDevicePolicy::Disabled)) {
        return FileDevicePolicy::Disabled;
    }

    let pat_pol = env_pattern
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(parse_file_device_value);
    if matches!(pat_pol, Some(FileDevicePolicy::Disabled)) {
        return FileDevicePolicy::Disabled;
    }

    let mut patterns = Vec::new();
    if let Some(conf_pol) = server_root.and_then(read_conf_policy) {
        match conf_pol {
            FileDevicePolicy::Disabled => return FileDevicePolicy::Disabled,
            FileDevicePolicy::Allow(p) => patterns.extend(p),
        }
    } else if env_pol.is_none() && pat_pol.is_none() {
        return FileDevicePolicy::Disabled;
    }

    if let Some(FileDevicePolicy::Allow(p)) = env_pol {
        patterns.extend(p);
    }
    if let Some(FileDevicePolicy::Allow(p)) = pat_pol {
        patterns.extend(p);
    }
    FileDevicePolicy::Allow(patterns)
}

#[derive(Clone, Copy)]
enum Quant {
    One,
    ZeroOrOne,
    ZeroOrMore,
    OneOrMore,
}

enum Matcher {
    Any,
    Literal(char),
    Class {
        negated: bool,
        ranges: Vec<(char, char)>,
    },
}

impl Matcher {
    fn matches(&self, c: char) -> bool {
        match self {
            Self::Any => true,
            Self::Literal(lit) => *lit == c,
            Self::Class { negated, ranges } => {
                let hit = ranges.iter().any(|&(lo, hi)| c >= lo && c <= hi);
                if *negated {
                    !hit
                } else {
                    hit
                }
            }
        }
    }
}

struct Atom {
    matcher: Matcher,
    quant: Quant,
}

struct MiniRegex {
    anchored_start: bool,
    anchored_end: bool,
    atoms: Vec<Atom>,
}

fn parse_char_class(chars: &[char], start: usize) -> Option<(Matcher, usize)> {
    let mut i = start;
    let negated = chars.get(i) == Some(&'^');
    if negated {
        i += 1;
    }
    let mut ranges = Vec::new();
    while i < chars.len() {
        if chars[i] == ']' && !ranges.is_empty() {
            return Some((Matcher::Class { negated, ranges }, i + 1));
        }
        let lo = if chars[i] == '\\' {
            i += 1;
            *chars.get(i)?
        } else {
            chars[i]
        };
        i += 1;
        if i + 1 < chars.len() && chars[i] == '-' && chars[i + 1] != ']' {
            i += 1;
            let hi = if chars[i] == '\\' {
                i += 1;
                *chars.get(i)?
            } else {
                chars[i]
            };
            i += 1;
            ranges.push((lo, hi));
        } else {
            ranges.push((lo, lo));
        }
    }
    None
}

fn compile_mini_regex(pattern: &str) -> Option<MiniRegex> {
    let chars: Vec<char> = pattern.chars().collect();
    let mut i = 0;
    let anchored_start = chars.first() == Some(&'^');
    if anchored_start {
        i += 1;
    }
    let mut anchored_end = false;
    let mut atoms = Vec::new();
    while i < chars.len() {
        let matcher = match chars[i] {
            '$' if i + 1 == chars.len() => {
                anchored_end = true;
                break;
            }
            '*' | '+' | '?' => return None,
            '.' => {
                i += 1;
                Matcher::Any
            }
            '\\' => {
                i += 1;
                let esc = *chars.get(i)?;
                i += 1;
                Matcher::Literal(esc)
            }
            '[' => {
                let (m, next_i) = parse_char_class(&chars, i + 1)?;
                i = next_i;
                m
            }
            c => {
                i += 1;
                Matcher::Literal(c)
            }
        };
        let quant = match chars.get(i) {
            Some('*') => {
                i += 1;
                Quant::ZeroOrMore
            }
            Some('+') => {
                i += 1;
                Quant::OneOrMore
            }
            Some('?') => {
                i += 1;
                Quant::ZeroOrOne
            }
            _ => Quant::One,
        };
        atoms.push(Atom { matcher, quant });
    }
    Some(MiniRegex {
        anchored_start,
        anchored_end,
        atoms,
    })
}

fn expand_eps(atoms: &[Atom], states: &mut [bool]) {
    for (idx, atom) in atoms.iter().enumerate() {
        if states[idx] && matches!(atom.quant, Quant::ZeroOrMore | Quant::ZeroOrOne) {
            states[idx + 1] = true;
        }
    }
}

/// Match `path` against a `FileDevice` allowlist rule in strictly polynomial
/// `O(|pattern| * |path|)` time (no backtracking/ReDoS).
///
/// Supports plain path/prefix rules (`/var/spool/out/` directory prefix,
/// `/var/spool/out/file.ps` exact path) and anchored regex rules such as
/// `^/tmp/`, `^/dev/tty[A-Za-z0-9._]+$`, or `^/var/spool/out/[^/]+\.pdf$`.
fn pattern_matches(pattern: &str, path: &str) -> bool {
    if pattern.starts_with('/') {
        return if pattern.ends_with('/') {
            path.starts_with(pattern) && path.len() > pattern.len()
        } else {
            path == pattern
        };
    }
    let Some(re) = compile_mini_regex(pattern) else {
        return false;
    };
    let m = re.atoms.len();
    let mut states = vec![false; m + 1];
    states[0] = true;
    expand_eps(&re.atoms, &mut states);
    if !re.anchored_end && states[m] {
        return true;
    }
    for c in path.chars() {
        let mut next = vec![false; m + 1];
        if !re.anchored_start {
            next[0] = true;
        }
        for (idx, atom) in re.atoms.iter().enumerate() {
            if states[idx] && atom.matcher.matches(c) {
                next[idx + 1] = true;
                if matches!(atom.quant, Quant::ZeroOrMore | Quant::OneOrMore) {
                    next[idx] = true;
                }
            }
        }
        expand_eps(&re.atoms, &mut next);
        states = next;
        if !re.anchored_end && states[m] {
            return true;
        }
    }
    states[m]
}

/// Extract the filesystem path from `file:///path`, `file://localhost/path`,
/// `file:/path`, or `file://` (empty maps to `/dev/null`).
fn parse_file_uri(uri: &str) -> Option<String> {
    let (scheme, rest) = uri.split_once(':')?;
    if !scheme.eq_ignore_ascii_case("file") {
        return None;
    }
    let path_part = if let Some(after_slashes) = rest.strip_prefix("//") {
        let stripped = after_slashes
            .split(['?', '#'])
            .next()
            .unwrap_or(after_slashes);
        if stripped.is_empty() {
            return Some("/dev/null".to_string());
        }
        if stripped.starts_with('/') {
            stripped
        } else if let Some((host, tail)) = stripped.split_once('/') {
            if !host.eq_ignore_ascii_case("localhost") {
                return None;
            }
            // Keep leading `/` on the local path.
            &stripped[host.len()..host.len() + 1 + tail.len()]
        } else {
            return None;
        }
    } else if rest.starts_with('/') {
        rest.split(['?', '#']).next().unwrap_or(rest)
    } else {
        return None;
    };
    let decoded = bc::percent_decode(path_part);
    if decoded.chars().any(char::is_control) {
        return None;
    }
    Some(decoded)
}

/// Resolve the target's parent directory, enforce `policy` against both the
/// requested and resolved paths, and open with `O_NOFOLLOW`, `O_TRUNC`, `0600`
/// mode, rejecting traversal, symlinks, FIFOs, and non-regular targets (except
/// `/dev/null`) both before open (prevents FIFO hang) and via post-open `fstat`.
fn open_target(path: &str, policy: &FileDevicePolicy) -> io::Result<File> {
    bc::validate_no_traversal(path)?;
    if path
        .split('/')
        .skip(1)
        .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "non-canonical path is forbidden",
        ));
    }

    let p = Path::new(path);
    let file_name = p
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid target filename"))?;
    let parent = p
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid target parent"))?;
    let canon_parent = std::fs::canonicalize(parent)?;
    let resolved = canon_parent.join(file_name);
    let resolved_str = resolved
        .to_str()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "non-UTF-8 resolved path"))?;
    let safe_display = bc::sanitize_field(resolved_str);

    if !policy.allows_path(path) || !policy.allows_path(resolved_str) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{safe_display} disallowed by FileDevice policy"),
        ));
    }

    match std::fs::symlink_metadata(&resolved) {
        Ok(meta) => {
            let ft = meta.file_type();
            if ft.is_symlink() || (!ft.is_file() && resolved_str != "/dev/null") {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("{safe_display} is not a regular file"),
                ));
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }

    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(bc::O_NOFOLLOW);
    }
    let file = opts.open(&resolved)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() && resolved_str != "/dev/null" {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{safe_display} is not a regular file"),
        ));
    }
    Ok(file)
}

fn print_with_policy(
    inv: &bc::Invocation,
    env_val: Option<&str>,
    env_pattern: Option<&str>,
    server_root: Option<&Path>,
) -> i32 {
    let policy = resolve_policy(env_val, env_pattern, server_root);
    if !policy.is_enabled() {
        let msg = "file: FileDevice is disabled (set CUPS_FILE_DEVICE_PATTERN or FileDevice)";
        bc::error(format_args!("{msg}"));
        return bc::code::FAILED;
    }
    let Some(path) = parse_file_uri(&inv.device_uri) else {
        let redacted = bc::redact_uri(&inv.device_uri);
        bc::error(format_args!("file: bad device URI {redacted}"));
        return bc::code::FAILED;
    };
    let safe_path = bc::sanitize_field(&path);
    let mut out = match open_target(&path, &policy) {
        Ok(f) => f,
        Err(e) => {
            bc::error(format_args!("file: cannot open {safe_path}: {e}"));
            return bc::code::FAILED;
        }
    };
    let mut doc = match bc::document(inv) {
        Ok(d) => d,
        Err(e) => {
            bc::error(format_args!("file: cannot open document: {e}"));
            return bc::code::FAILED;
        }
    };
    match io::copy(&mut doc, &mut out) {
        Ok(n) => {
            bc::info(format_args!("file: wrote {n} bytes to {safe_path}"));
            bc::code::OK
        }
        Err(e) => {
            bc::error(format_args!("file: write to {safe_path} failed: {e}"));
            bc::code::FAILED
        }
    }
}

fn main() {
    bc::run(
        || bc::code::OK,
        |inv| {
            let env_val = env::var("CUPS_FILE_DEVICE").ok();
            let env_pattern = env::var("CUPS_FILE_DEVICE_PATTERN").ok();
            let server_root = env::var("CUPS_SERVERROOT").ok().map(PathBuf::from);
            print_with_policy(
                &inv,
                env_val.as_deref(),
                env_pattern.as_deref(),
                server_root.as_deref(),
            )
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_enforces_env_pattern_and_cups_files_conf() {
        assert_eq!(resolve_policy(None, None, None), FileDevicePolicy::Disabled);
        assert!(resolve_policy(Some("yes"), None, None).is_enabled());
        assert!(resolve_policy(Some("1"), None, None).is_enabled());
        assert!(resolve_policy(Some(".*"), None, None).is_enabled());
        assert!(!resolve_policy(Some("no"), None, None).is_enabled());
        assert!(!resolve_policy(Some("invalid"), None, None).is_enabled());
        assert!(!resolve_policy(Some("yes"), Some("invalid"), None).is_enabled());

        let dir = env::temp_dir().join(format!("pw-file-pol-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        assert!(!resolve_policy(None, None, Some(&dir)).is_enabled());

        std::fs::write(dir.join("cups-files.conf"), "# comment\nFileDevice Yes\n").unwrap();
        assert!(resolve_policy(None, None, Some(&dir)).is_enabled());
        // Explicit env "no" overrides cups-files.conf.
        assert!(!resolve_policy(Some("no"), None, Some(&dir)).is_enabled());
        // Pattern in env narrows FileDevice Yes from cups-files.conf.
        let narrowed = resolve_policy(Some("yes"), Some("^/tmp/allowed/"), Some(&dir));
        assert!(narrowed.allows_path("/tmp/allowed/a.ps"));
        assert!(!narrowed.allows_path("/etc/passwd"));

        // LEG-04: CUPS_FILE_DEVICE=yes MUST NOT override FileDevice No in cups-files.conf!
        std::fs::write(
            dir.join("cups-files.conf"),
            "FileDevice Yes\nFileDevice No\n",
        )
        .unwrap();
        assert!(!resolve_policy(None, None, Some(&dir)).is_enabled());
        assert!(!resolve_policy(Some("yes"), None, Some(&dir)).is_enabled());
        assert!(!FileDevicePolicy::Disabled.allows_path("/tmp/a"));

        // LEG-04: FileDevice pattern in cups-files.conf is enforced even when CUPS_FILE_DEVICE=yes!
        std::fs::write(dir.join("cups-files.conf"), "FileDevice ^/var/spool/out/\n").unwrap();
        let conf_pat = resolve_policy(Some("yes"), None, Some(&dir));
        assert!(conf_pat.allows_path("/var/spool/out/job1.ps"));
        assert!(!conf_pat.allows_path("/tmp/evil.ps"));

        // Pattern directly in CUPS_FILE_DEVICE or CUPS_FILE_DEVICE_PATTERN without cups-files.conf.
        let direct_pat = resolve_policy(Some("^/tmp/direct/"), None, None);
        assert!(direct_pat.allows_path("/tmp/direct/x.ps"));
        assert!(!direct_pat.allows_path("/tmp/other/x.ps"));
        let env_only_pat = resolve_policy(None, Some("/tmp/exact.out"), None);
        assert!(env_only_pat.allows_path("/tmp/exact.out"));
        assert!(!env_only_pat.allows_path("/tmp/exact.out2"));
        let env_dir_pat = resolve_policy(None, Some("/tmp/dir/"), None);
        assert!(env_dir_pat.allows_path("/tmp/dir/file"));
        assert!(!env_dir_pat.allows_path("/tmp/dir/"));

        std::fs::write(
            dir.join("cups-files.conf"),
            "# comment only\nOtherKey 1\nFileDevice\n",
        )
        .unwrap();
        assert!(!resolve_policy(None, None, Some(&dir)).is_enabled());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mini_regex_pattern_matching_and_invalid_syntax() {
        assert!(pattern_matches("^/dev/tty[A-Za-z0-9._]+$", "/dev/ttyUSB0"));
        assert!(!pattern_matches("^/dev/tty[A-Za-z0-9._]+$", "/dev/tty"));
        assert!(!pattern_matches(
            "^/dev/tty[A-Za-z0-9._]+$",
            "/dev/ttyS0/bad"
        ));
        assert!(pattern_matches("^/tmp/[^/]+\\.pdf$", "/tmp/doc.pdf"));
        assert!(!pattern_matches("^/tmp/[^/]+\\.pdf$", "/tmp/sub/doc.pdf"));
        assert!(!pattern_matches("^/tmp/[^/]+\\.pdf$", "/tmp/docXpdf"));
        assert!(pattern_matches("^/tmp/a?b.*$", "/tmp/b"));
        assert!(pattern_matches("^/tmp/a?b.*$", "/tmp/ab123"));
        assert!(pattern_matches("^/tmp/[\\--\\.]?ok$", "/tmp/-ok"));
        assert!(pattern_matches("^/tmp/[\\-a-z]+$", "/tmp/-abc"));
        assert!(pattern_matches(".*", "/anything"));
        assert!(pattern_matches("out\\.ps$", "/tmp/out.ps"));
        assert!(pattern_matches("^$", ""));
        // Invalid regex syntax fails closed.
        for bad in ["*abc", "+abc", "?abc", "^/tmp/[unclosed", "^/tmp/\\"] {
            assert!(!pattern_matches(bad, "/tmp/x"), "must reject {bad}");
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn truncates_rejects_symlink_traversal_and_enforces_pattern_on_resolved_path() {
        let dir = env::temp_dir().join(format!("pw-file-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let allowed_dir = dir.join("allowed");
        let outside_dir = dir.join("outside");
        std::fs::create_dir_all(&allowed_dir).unwrap();
        std::fs::create_dir_all(&outside_dir).unwrap();
        let src = dir.join("input.txt");
        let dst = allowed_dir.join("out.txt");
        let fresh = allowed_dir.join("brand-new.txt");
        std::fs::write(&src, b"second-job").unwrap();
        std::fs::write(&dst, b"first-job-that-must-be-truncated").unwrap();

        let inv = bc::Invocation {
            job_id: 1,
            user: "u".into(),
            title: "t".into(),
            copies: 1,
            options: String::new(),
            file: Some(src.to_string_lossy().into_owned()),
            device_uri: format!("file://{}", dst.display()),
        };

        // Policy disabled -> rejected.
        assert_eq!(print_with_policy(&inv, None, None, None), bc::code::FAILED);

        // URI parsing matrix (`file:/path`, `file://localhost/path`, queries, bad hosts/schemes, LEG-03 controls).
        for (uri, want) in [
            ("file:/tmp/out.ps", Some("/tmp/out.ps")),
            ("file://localhost/tmp/out.ps", Some("/tmp/out.ps")),
            (
                "file://localhost/tmp/out%201.ps?x=1#f",
                Some("/tmp/out 1.ps"),
            ),
            ("file:///tmp/bad%0aERROR:%20forged", None),
            ("file:///tmp/bad%0d%0a", None),
            ("file://remote.example/tmp/out", None),
            ("file://remote", None),
            ("file:relative", None),
            ("http://localhost/tmp/out", None),
        ] {
            let got = parse_file_uri(uri);
            assert_eq!(got.as_deref(), want, "uri={uri}");
        }

        let canon_allowed = std::fs::canonicalize(&allowed_dir).unwrap();
        let allow_pat = format!("^{}/", canon_allowed.display());

        // Policy enabled with pattern -> truncates existing and creates brand-new file inside allowlist.
        assert_eq!(
            print_with_policy(&inv, Some("yes"), Some(&allow_pat), None),
            bc::code::OK
        );
        assert_eq!(std::fs::read(&dst).unwrap(), b"second-job");

        // Outside allowlist -> rejected even with CUPS_FILE_DEVICE=yes!
        let outside_dst = outside_dir.join("escape.txt");
        let inv_outside = bc::Invocation {
            device_uri: format!("file://{}", outside_dst.display()),
            ..inv.clone()
        };
        assert_eq!(
            print_with_policy(&inv_outside, Some("yes"), Some(&allow_pat), None),
            bc::code::FAILED
        );
        assert!(!outside_dst.exists());

        // LEG-04: symlinked parent directory escaping allowlist -> resolved path fails pattern check!
        #[cfg(unix)]
        {
            let sym_dir = allowed_dir.join("escape_dir");
            std::os::unix::fs::symlink(&outside_dir, &sym_dir).unwrap();
            let inv_sym_parent = bc::Invocation {
                device_uri: format!("file://{}/pwn.txt", sym_dir.display()),
                ..inv.clone()
            };
            assert_eq!(
                print_with_policy(&inv_sym_parent, Some("yes"), Some(&allow_pat), None),
                bc::code::FAILED
            );
            assert!(!outside_dir.join("pwn.txt").exists());
        }

        let inv_fresh = bc::Invocation {
            device_uri: format!("file://{}", fresh.display()),
            ..inv.clone()
        };
        assert_eq!(
            print_with_policy(&inv_fresh, Some("yes"), None, None),
            bc::code::OK
        );
        assert_eq!(std::fs::read(&fresh).unwrap(), b"second-job");

        let inv_single = bc::Invocation {
            device_uri: format!("file:{}", dst.display()),
            ..inv.clone()
        };
        assert_eq!(
            print_with_policy(&inv_single, Some("yes"), None, None),
            bc::code::OK
        );

        // Parent path is a regular file (`ENOTDIR`) -> fails cleanly.
        let inv_notdir = bc::Invocation {
            device_uri: format!("file://{}/child", fresh.display()),
            ..inv.clone()
        };
        assert_eq!(
            print_with_policy(&inv_notdir, Some("yes"), None, None),
            bc::code::FAILED
        );

        // Non-canonical `//` and `/./` rejected.
        let inv_noncanon = bc::Invocation {
            device_uri: format!("file://{}/./out.txt", allowed_dir.display()),
            ..inv.clone()
        };
        assert_eq!(
            print_with_policy(&inv_noncanon, Some("yes"), None, None),
            bc::code::FAILED
        );

        // FIFO target must be rejected before open without blocking!
        let fifo = dir.join("pipe.fifo");
        let _ = std::fs::remove_file(&fifo);
        if std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .is_ok_and(|s| s.success())
        {
            let inv_fifo = bc::Invocation {
                device_uri: format!("file://{}", fifo.display()),
                ..inv.clone()
            };
            assert_eq!(
                print_with_policy(&inv_fifo, Some("yes"), None, None),
                bc::code::FAILED
            );
        }

        // `/dev/null` via `file://` empty path works when allowed.
        let inv_null = bc::Invocation {
            device_uri: "file://".into(),
            ..inv.clone()
        };
        assert_eq!(
            print_with_policy(&inv_null, Some("yes"), None, None),
            bc::code::OK
        );

        // Traversal, symlink, non-regular `/dev/zero`, bad URI, and missing document fail cleanly.
        #[cfg(unix)]
        let link = {
            let l = allowed_dir.join("sym.txt");
            let _ = std::fs::remove_file(&l);
            std::os::unix::fs::symlink(&dst, &l).unwrap();
            l
        };
        let mut fail_cases = vec![
            (
                format!("file://{}/../escape.txt", allowed_dir.display()),
                inv.file.clone(),
            ),
            ("file:///dev/zero".into(), inv.file.clone()),
            ("ipp://host/p".into(), inv.file.clone()),
            (
                format!("file://{}", dst.display()),
                Some(dir.join("missing").to_string_lossy().into_owned()),
            ),
        ];
        #[cfg(unix)]
        fail_cases.push((format!("file://{}", link.display()), inv.file.clone()));
        for (uri, file_arg) in fail_cases {
            let case_inv = bc::Invocation {
                device_uri: uri,
                file: file_arg,
                ..inv.clone()
            };
            assert_eq!(
                print_with_policy(&case_inv, Some("yes"), None, None),
                bc::code::FAILED
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
