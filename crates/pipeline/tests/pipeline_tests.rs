use std::collections::HashMap;
use std::fs;
use std::io::{self, Read};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::time::Duration;

use cups_config::{Config, CupsFilesConfig, CupsdConfig, Sandboxing};
use mime_db::Conv;
use pipeline::{
    apply_current_process_sandbox, apply_sandbox_with_ops, backend_for_uri, build_cups_exec_args,
    build_landlock_rules, current_euid_egid, exec_verified_executable, format_job_options,
    has_custom_cups_exec_profile_overrides, is_allowed_backend_device_path, is_clean_abs_rule_path,
    is_network_backend_scheme, is_prohibited_pipeline_env, is_valid_env_name, kill_pid,
    kill_process_group, open_trusted_executable, parse_kv_pairs, parse_page_event,
    parse_ppd_filters, parse_proc_status_ids, parse_state_changes, parse_status_line,
    render_cups_exec_profile, resolve_backend_device_paths, resolve_trusted_executable,
    resolve_trusted_executable_with_upg, sandbox_profile_name, sandbox_profile_name_for_stage,
    sanitize_env_value, sanitize_extra_env, spawn_stderr_reader_bounded, try_backend_for_uri,
    validate_program_name, validate_stage_privilege_drop, validate_uri_scheme,
    verify_directory_chain, verify_executable_metadata, verify_executable_metadata_with_upg,
    verify_executable_path, verify_executable_path_with_upg, BackChannel, BackendExit, FilterExit,
    JobDocument, JobSpec, KillSignal, LandlockContext, LogSeverity, OsSandboxOps, OsSignalSender,
    PageEvent, PipelineExit, PpdFilter, SandboxConfig, SandboxOps, SecurityPolicy, SideChannel,
    SideChannelCommand, SideChannelMessage, SideChannelStatus, SignalSender, SpawnOptions, StatBuf,
    StateChange, StatusEvent, StatusMessage, CUPS_BC_FD, CUPS_SC_FD,
    DEFAULT_STATUS_CHANNEL_CAPACITY,
};
use sys::{LandlockRule, LandlockStatus, NetworkPolicy, Rlimits, SeccompStatus};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TestDir(PathBuf);

impl TestDir {
    fn new(prefix: &str) -> Self {
        let id = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("pw-pipe-{prefix}-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create test dir");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).expect("chmod dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn write_script(dir: &Path, name: &str, body: &str) -> PathBuf {
    fs::create_dir_all(dir).expect("mkdir");
    fs::set_permissions(dir, fs::Permissions::from_mode(0o755)).expect("chmod dir");
    let path = dir.join(name);
    fs::write(&path, body).expect("write script");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).expect("chmod 755");
    path
}

/// Install a pass-through mock `daemon/cups-exec` inside `root` for non-root
/// `Sandboxing::Strict` integration tests (validating CRYPTO-13 auto-discovery).
fn install_mock_cups_exec(root: &Path) -> PathBuf {
    write_script(
        &root.join("daemon"),
        "cups-exec",
        r#"#!/bin/sh
set -eu
prog="$5"
shift 6
exec "$prog" "$@"
"#,
    )
}

fn base_spec(root: &Path, data_file: PathBuf, backend: &str, uri: &str) -> JobSpec {
    JobSpec {
        printer: "testq".into(),
        job_id: 42,
        username: "alice".into(),
        title: "Quarterly Report".into(),
        copies: 2,
        options: "media=letter sides=two-sided-long-edge".into(),
        data_file,
        src_type: "text/plain".into(),
        dst_type: "application/vnd.cups-raw".into(),
        device_uri: uri.into(),
        filter_dir: root.join("filter"),
        backend_dir: root.join("backend"),
        backend: backend.into(),
        env: HashMap::new(),
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn multi_filter_pipeline_fixes_argv6_strips_device_uri_and_parses_statbuf() {
    let td = TestDir::new("multifilter");
    install_mock_cups_exec(td.path());
    let filter_dir = td.path().join("filter");
    let backend_dir = td.path().join("backend");
    let spool = td.path().join("d00042-001");
    let out_file = td.path().join("backend_out.txt");
    fs::write(&spool, b"PAYLOAD").expect("write spool");

    // Stage 1: MUST receive 6 args (data_file as $6), NO DEVICE_URI, NO LD_PRELOAD, safe PATH.
    write_script(
        &filter_dir,
        "f1",
        r#"#!/bin/sh
set -eu
if [ "$#" -ne 6 ]; then echo "ERROR: f1 expected 6 args got $#" >&2; exit 11; fi
if [ -n "${DEVICE_URI:-}" ]; then echo "ERROR: f1 saw DEVICE_URI" >&2; exit 12; fi
if [ -n "${LD_PRELOAD:-}" ]; then echo "ERROR: f1 saw LD_PRELOAD" >&2; exit 13; fi
if [ "${CUSTOM_OK:-}" != "yes" ]; then echo "ERROR: f1 missing CUSTOM_OK" >&2; exit 14; fi
echo "INFO: stage 1 started" >&2
echo "STATE: +marker-supply-low-warning" >&2
echo "PAGE: 1 1 media=letter" >&2
echo "ATTR: marker-levels=50 job-media-sheets=1" >&2
echo "PPD: PageSize=Letter" >&2
printf '%s:f1' "$(cat "$6")"
"#,
    );

    // Stage 2: MUST receive 5 args (NO $6!), reads stdin from f1, NO DEVICE_URI.
    write_script(
        &filter_dir,
        "f2",
        r#"#!/bin/sh
set -eu
if [ "$#" -ne 5 ]; then echo "ERROR: f2 expected 5 args got $#" >&2; exit 21; fi
if [ -n "${DEVICE_URI:-}" ]; then echo "ERROR: f2 saw DEVICE_URI" >&2; exit 22; fi
echo "WARNING: stage 2 warning" >&2
echo "DEBUG: stage 2 debug" >&2
printf '%s:f2' "$(cat)"
"#,
    );

    // Stage 3: MUST receive 5 args, reads stdin from f2.
    write_script(
        &filter_dir,
        "f3",
        r#"#!/bin/sh
set -eu
if [ "$#" -ne 5 ]; then echo "ERROR: f3 expected 5 args got $#" >&2; exit 31; fi
echo "NOTICE: stage 3 notice" >&2
echo "PAGE: total 2" >&2
printf '%s:f3' "$(cat)"
"#,
    );

    // Backend: MUST receive 5 args (preceded by filters), MUST receive DEVICE_URI!
    write_script(
        &backend_dir,
        "ipp",
        &format!(
            r#"#!/bin/sh
set -eu
if [ "$#" -ne 5 ]; then echo "ERROR: backend expected 5 args got $#" >&2; exit 41; fi
if [ "${{DEVICE_URI:-}}" != "ipps://user:secret@printer.local:631/ipp/print" ]; then
    echo "ERROR: backend missing DEVICE_URI" >&2
    exit 42
fi
echo "STATE: -marker-supply-low-warning" >&2
echo "DEBUG2: backend trace" >&2
echo "unprefixed backend diagnostic" >&2
printf 'backend-stdout-ok'
printf '%s:backend' "$(cat)" > "{}"
"#,
            out_file.display()
        ),
    );

    let mut spec = base_spec(
        td.path(),
        spool,
        "ipp",
        "ipps://user:secret@printer.local:631/ipp/print",
    );
    spec.env.insert("LD_PRELOAD".into(), "/evil.so".into());
    spec.env.insert("PATH".into(), "/evil/bin".into());
    spec.env
        .insert("DEVICE_URI".into(), "evil://injected".into());
    spec.env.insert("CUSTOM_OK".into(), "yes".into());

    let chain = vec![
        Conv {
            src: "text/plain".into(),
            dst: "application/pdf".into(),
            cost: 10,
            program: "f1".into(),
        },
        Conv {
            src: "application/pdf".into(),
            dst: "application/pdf".into(),
            cost: 0,
            program: "-".into(), // passthrough skipped cleanly
        },
        Conv {
            src: "application/pdf".into(),
            dst: "image/pwg-raster".into(),
            cost: 10,
            program: "f2".into(),
        },
        Conv {
            src: "*/*".into(),
            dst: "*/*".into(),
            cost: 10,
            program: "f3".into(),
        },
    ];

    let opts = SpawnOptions {
        enable_backchannel: true,
        enable_sidechannel: true,
        ppd: Some(td.path().join("test.ppd")),
        printer_info: Some("Lobby Laser".into()),
        printer_location: Some("Floor 3".into()),
        server_root: Some(td.path().to_path_buf()),
        server_bin: Some(td.path().to_path_buf()),
        data_dir: Some(td.path().to_path_buf()),
        cache_dir: Some(td.path().to_path_buf()),
        request_root: Some(td.path().to_path_buf()),
        state_dir: Some(td.path().to_path_buf()),
        temp_dir: Some(td.path().to_path_buf()),
        rip_max_cache: Some("64m".into()),
        document_number: Some(1),
        document_name: Some("doc1.txt".into()),
        capture_backend_stdout: true,
        ..SpawnOptions::default()
    };

    let mut pipe = spec.spawn_with_options(&chain, &opts).expect("spawn");
    assert!(pipe.pgid().is_some());
    assert_eq!(pipe.pids().len(), 4);
    // BUG-14: Parent ends of backchannel/sidechannel are closed immediately after
    // wiring into child fd 3/4 so zero FDs leak in the parent.
    assert!(pipe.backchannel().is_none());
    assert!(pipe.sidechannel().is_none());
    assert!(pipe.take_backchannel().is_none());
    assert!(pipe.take_sidechannel().is_none());

    let mut b_out = String::new();
    pipe.take_backend_stdout()
        .expect("backend stdout")
        .read_to_string(&mut b_out)
        .expect("read backend stdout");
    assert_eq!(b_out, "backend-stdout-ok");

    let rx = pipe.take_status_receiver().expect("status rx");
    let exit = pipe.wait_all().expect("wait_all");
    assert!(exit.is_ok(), "unexpected exit: {exit:?}");
    assert_eq!(exit.backend, BackendExit::Ok);
    assert_eq!(exit.filters.len(), 3);

    // Crucial P0 verification: data flowed through f1 -> f2 -> f3 -> backend sequentially!
    let result = fs::read_to_string(&out_file).expect("read backend out");
    assert_eq!(result, "PAYLOAD:f1:f2:f3:backend");

    let events: Vec<_> = rx.try_iter().collect();
    assert!(events.iter().any(|m| {
        !m.is_backend
            && m.event
                == StatusEvent::Log {
                    severity: LogSeverity::Info,
                    message: "stage 1 started".into(),
                }
    }));
    assert!(events.iter().any(|m| {
        m.event == StatusEvent::State(vec![StateChange::Add("marker-supply-low-warning".into())])
    }));
    assert!(events.iter().any(|m| {
        m.event
            == StatusEvent::Page(PageEvent::Sheet {
                page: 1,
                copies: 1,
                extra: Some("media=letter".into()),
            })
    }));
    assert!(events
        .iter()
        .any(|m| m.event == StatusEvent::Page(PageEvent::Total(2))));
    assert!(events.iter().any(|m| {
        m.is_backend
            && m.event
                == StatusEvent::State(vec![StateChange::Remove(
                    "marker-supply-low-warning".into(),
                )])
    }));
}

#[test]
fn empty_chain_passes_data_file_to_backend_and_drain_status_works() {
    let td = TestDir::new("empty-chain");
    install_mock_cups_exec(td.path());
    let backend_dir = td.path().join("backend");
    let spool = td.path().join("d00001-001");
    let out_file = td.path().join("direct.txt");
    fs::write(&spool, b"DIRECT-RAW").expect("write spool");

    write_script(
        &backend_dir,
        "socket",
        &format!(
            r#"#!/bin/sh
set -eu
if [ "$#" -ne 6 ]; then exit 99; fi
echo "INFO: direct print" >&2
cat "$6" > "{}"
"#,
            out_file.display()
        ),
    );

    let spec = base_spec(td.path(), spool, "", "socket://127.0.0.1:9100");
    let mut pipe = spec.spawn(&[]).expect("spawn direct");
    assert!(pipe.filters.is_empty());
    let status = pipe.backend.wait().expect("wait backend");
    assert!(status.success());
    // Wait briefly for stderr thread then drain internal status receiver directly.
    std::thread::sleep(Duration::from_millis(40));
    let drained = pipe.drain_status_events();
    assert!(drained.iter().any(|m| m.is_backend));
    assert_eq!(fs::read_to_string(&out_file).expect("read"), "DIRECT-RAW");
}

#[test]
fn spawn_with_external_status_tx_and_cups_exec_wrapper() {
    let td = TestDir::new("cupsexec");
    let filter_dir = td.path().join("filter");
    let backend_dir = td.path().join("backend");
    let daemon_dir = td.path().join("daemon");
    let spool = td.path().join("d00002-001");
    let out_file = td.path().join("exec_out.txt");
    fs::write(&spool, b"EXEC-DATA").expect("write spool");

    // Mock cups-exec: verifies 6+ args (<profile> <uid> <gid> <nice> <prog> <argv0> [args...])
    // and execs `<prog>` with `[args...]`.
    let mock_exec = write_script(
        &daemon_dir,
        "cups-exec",
        r#"#!/bin/sh
set -eu
profile="$1"; uid="$2"; gid="$3"; nice="$4"; prog="$5"; argv0="$6"
shift 6
echo "DEBUG: cups-exec profile=$profile uid=$uid gid=$gid nice=$nice argv0=$argv0" >&2
exec "$prog" "$@"
"#,
    );

    write_script(
        &filter_dir,
        "upper",
        r#"#!/bin/sh
tr 'a-z' 'A-Z' < "$6"
"#,
    );
    write_script(
        &backend_dir,
        "file",
        &format!(
            r#"#!/bin/sh
cat > "{}"
"#,
            out_file.display()
        ),
    );

    let spec = base_spec(td.path(), spool, "file", "file:///dev/null");
    let (tx, rx) = mpsc::channel();
    let mut opts = SpawnOptions {
        status_tx: Some(tx),
        enable_backchannel: false,
        ..SpawnOptions::default()
    };
    opts.sandbox.cups_exec_path = Some(mock_exec);
    opts.sandbox.mode = Sandboxing::Strict;
    opts.sandbox.nice = 5;

    let chain = vec![Conv {
        src: "text/plain".into(),
        dst: "application/vnd.cups-raw".into(),
        cost: 10,
        program: "upper".into(),
    }];

    let pipe = spec
        .spawn_with_options(&chain, &opts)
        .expect("spawn via cups-exec");
    assert_eq!(pipe.drain_status_events(), Vec::new()); // external tx owns events
    let exit = pipe.wait_all().expect("wait");
    assert!(exit.is_ok());
    assert_eq!(fs::read_to_string(&out_file).expect("read"), "EXEC-DATA");

    let msgs: Vec<_> = rx.try_iter().collect();
    assert!(msgs
        .iter()
        .any(|m| m.raw.contains("cups-exec profile=strict ")));
    assert!(msgs
        .iter()
        .any(|m| m.raw.contains("cups-exec profile=strict-backend ")));

    // Sandboxing::Off bypasses cups-exec even if path is configured.
    opts.sandbox.mode = Sandboxing::Off;
    let pipe_off = spec.spawn_with_options(&chain, &opts).expect("spawn off");
    assert!(pipe_off.wait_all().expect("wait off").is_ok());

    // Invalid cups_exec_path ("/") fails cleanly before spawning.
    opts.sandbox.mode = Sandboxing::Strict;
    opts.sandbox.cups_exec_path = Some(PathBuf::from("/"));
    assert!(spec.spawn_with_options(&chain, &opts).is_err());

    // Mid-chain spawn error (nonexistent interpreter in stage 2 / backend) cleans up stage 1.
    write_script(&filter_dir, "bad_f2", "#!/nonexistent/interp-xyz\n");
    write_script(&backend_dir, "bad_be", "#!/nonexistent/interp-xyz\n");
    let mut clean_opts = SpawnOptions::default();
    clean_opts.sandbox.mode = Sandboxing::Off;
    let bad_chain = vec![
        Conv {
            src: "text/plain".into(),
            dst: "text/mid".into(),
            cost: 10,
            program: "upper".into(),
        },
        Conv {
            src: "text/mid".into(),
            dst: "application/vnd.cups-raw".into(),
            cost: 10,
            program: "bad_f2".into(),
        },
    ];
    assert!(spec.spawn_with_options(&bad_chain, &clean_opts).is_err());
    assert!(spec
        .spawn_filters_only(&bad_chain, &clean_opts, Stdio::piped())
        .is_err());

    let mut bad_be_spec = spec.clone();
    bad_be_spec.backend = "bad_be".into();
    bad_be_spec.device_uri = "bad-be://host".into();
    assert!(bad_be_spec.spawn_with_options(&chain, &clean_opts).is_err());
}

#[test]
fn spawn_filters_only_and_multi_document_helper() {
    let td = TestDir::new("filters-only");
    install_mock_cups_exec(td.path());
    let filter_dir = td.path().join("filter");
    let doc1 = td.path().join("doc1");
    fs::write(&doc1, b"hello").expect("write doc");

    write_script(
        &filter_dir,
        "wrap1",
        r#"#!/bin/sh
echo "INFO: wrap1" >&2
printf '[%s]' "$(cat "$6")"
"#,
    );
    write_script(
        &filter_dir,
        "wrap2",
        r#"#!/bin/sh
printf '<%s>' "$(cat)"
"#,
    );

    let base = base_spec(
        td.path(),
        PathBuf::from("/unused"),
        "file",
        "file:///dev/null",
    );
    let jdoc = JobDocument {
        number: 2,
        name: Some("second.txt".into()),
        data_file: doc1,
        src_type: "text/plain".into(),
        chain: vec![
            Conv {
                src: "text/plain".into(),
                dst: "text/step1".into(),
                cost: 10,
                program: "wrap1".into(),
            },
            Conv {
                src: "text/step1".into(),
                dst: "text/step2".into(),
                cost: 10,
                program: "wrap2".into(),
            },
        ],
    };

    let (doc_spec, doc_opts) = base.for_document(&jdoc, &SpawnOptions::default());
    assert_eq!(doc_opts.document_number, Some(2));
    assert_eq!(doc_opts.document_name.as_deref(), Some("second.txt"));

    // Empty filter chain errors cleanly.
    assert!(doc_spec
        .spawn_filters_only(&[], &doc_opts, Stdio::piped())
        .is_err());

    let mut run = doc_spec
        .spawn_filters_only(&jdoc.chain, &doc_opts, Stdio::piped())
        .expect("spawn_filters_only");
    assert!(run.pgid().is_some());
    let rx = run.take_status_receiver().expect("rx");
    let mut output = String::new();
    run.stdout
        .take()
        .expect("stdout")
        .read_to_string(&mut output)
        .expect("read");
    let exits = run.wait_all().expect("wait");
    assert_eq!(exits.len(), 2);
    assert!(exits.iter().all(|e| e.success()));
    assert_eq!(output, "<[hello]>");
    assert!(rx.try_iter().any(|m| m.raw.contains("wrap1")));
}

struct RecordingSender(Vec<(u32, KillSignal)>);

impl SignalSender for RecordingSender {
    fn signal_group(&mut self, _pgid: i32, _sig: KillSignal) -> io::Result<()> {
        Ok(())
    }
    fn signal_pid(&mut self, pid: u32, sig: KillSignal) -> io::Result<()> {
        self.0.push((pid, sig));
        kill_pid(pid, sig)
    }
}

#[test]
fn kill_job_graceful_sigterm_and_sigkill_escalation() {
    let td = TestDir::new("killjob");
    install_mock_cups_exec(td.path());
    let filter_dir = td.path().join("filter");
    let backend_dir = td.path().join("backend");
    let spool = td.path().join("spool");
    fs::write(&spool, b"data").expect("write");

    // Case 1: graceful SIGTERM exit (exec replaces shell so no stray subshell holds pipes).
    write_script(&filter_dir, "sleeper", "#!/bin/sh\nexec sleep 30\n");
    write_script(&backend_dir, "socket", "#!/bin/sh\nexec sleep 30\n");

    let spec = base_spec(
        td.path(),
        spool.clone(),
        "socket",
        "socket://127.0.0.1:9100",
    );
    let chain = vec![Conv {
        src: "text/plain".into(),
        dst: "application/vnd.cups-raw".into(),
        cost: 10,
        program: "sleeper".into(),
    }];
    let mut pipe = spec.spawn(&chain).expect("spawn");
    let exit = pipe
        .kill_job(Duration::from_secs(2))
        .expect("kill_job graceful");
    assert!(!exit.is_ok());
    assert!(matches!(exit.backend, BackendExit::Signal(_)));

    // Case 2: BOTH filter and backend ignore SIGTERM -> escalates to SIGKILL after delay.
    write_script(
        &filter_dir,
        "stubborn_f",
        "#!/bin/sh\ntrap '' TERM\nsleep 30\n",
    );
    write_script(
        &backend_dir,
        "stubborn",
        "#!/bin/sh\ntrap '' TERM\nsleep 30\n",
    );
    let mut spec2 = base_spec(td.path(), spool.clone(), "stubborn", "stubborn://host");
    let chain_stubborn = vec![Conv {
        src: "text/plain".into(),
        dst: "application/vnd.cups-raw".into(),
        cost: 10,
        program: "stubborn_f".into(),
    }];
    let opts2 = SpawnOptions {
        process_group: true,
        ..SpawnOptions::default()
    };
    let mut pipe2 = spec2
        .spawn_with_options(&chain_stubborn, &opts2)
        .expect("spawn stubborn");
    // Give shells a tiny moment to install trap.
    std::thread::sleep(Duration::from_millis(50));
    let exit2 = pipe2
        .kill_job(Duration::from_millis(80))
        .expect("kill_job escalate");
    assert!(!exit2.is_ok());
    assert_eq!(exit2.filters.len(), 1);

    // Case 3: `process_group: false` exercises per-PID signaling path via custom SignalSender.
    spec2.backend = "socket".into();
    spec2.device_uri = "socket://127.0.0.1:9100".into();
    let opts3 = SpawnOptions {
        process_group: false,
        ..SpawnOptions::default()
    };
    let mut pipe3 = spec2
        .spawn_with_options(&chain, &opts3)
        .expect("spawn no pg");
    assert!(pipe3.pgid().is_none());
    let mut rec = RecordingSender(Vec::new());
    let exit3 = pipe3
        .kill_job_with_sender(Duration::from_secs(1), &mut rec)
        .expect("kill no pg");
    assert!(!exit3.is_ok());
    assert_eq!(rec.0.len(), 2);
    assert!(rec.0.iter().all(|(_, s)| *s == KillSignal::Term));

    // Safety guard: unsafe pgid/pid values rejected; nonexistent pid returns kill error.
    assert!(kill_process_group(0, KillSignal::Term).is_err());
    assert!(kill_process_group(1, KillSignal::Kill).is_err());
    assert!(kill_process_group(-5, KillSignal::Term).is_err());
    assert!(kill_pid(0, KillSignal::Term).is_err());
    assert!(kill_pid(1, KillSignal::Kill).is_err());
    let mut os_sender = OsSignalSender;
    assert!(os_sender.signal_pid(999_999_999, KillSignal::Term).is_err());
}

#[test]
#[allow(clippy::too_many_lines)]
fn security_uri_scheme_path_traversal_permissions_and_env() {
    // URI schemes
    assert_eq!(validate_uri_scheme("ipp://h/p").expect("ok"), "ipp");
    assert_eq!(validate_uri_scheme("HTTPS://h/p").expect("ok"), "https");
    assert_eq!(validate_uri_scheme("x+v1.2-a:foo").expect("ok"), "x+v1.2-a");
    assert_eq!(try_backend_for_uri("http://h/p").expect("ok"), "ipp");
    assert_eq!(try_backend_for_uri("https://h/p").expect("ok"), "ipp");
    assert_eq!(try_backend_for_uri("ipps://h/p").expect("ok"), "ipp");
    assert_eq!(
        try_backend_for_uri("socket://h:9100").expect("ok"),
        "socket"
    );
    assert_eq!(backend_for_uri("lpd://h/q"), "lpd");
    assert_eq!(backend_for_uri("/bin/sh:x"), "");

    for bad in [
        "noscheme",
        ":empty",
        "1bad://x",
        "/bin/sh:foo",
        "../evil:bar",
        "a..b:foo",
        "bad/scheme:x",
        "bad scheme:x",
        "bad\x00:x",
        "ipp://host/p\r\nEvil: 1",
        &format!("{}:x", "a".repeat(65)),
    ] {
        assert!(
            validate_uri_scheme(bad).is_err(),
            "expected err for {bad:?}"
        );
    }

    // Program names
    assert!(validate_program_name("pdftoraster").is_ok());
    for bad in [
        "",
        "-",
        "../evil",
        "a/../b",
        "bad\0name",
        "bad name",
        "bad\n",
        "a\\b",
    ] {
        assert!(
            validate_program_name(bad).is_err(),
            "expected err for {bad:?}"
        );
    }

    // On-disk resolution security checks
    let td = TestDir::new("sec");
    let trusted = td.path().join("filter");
    let outside = td.path().join("outside");
    let ok_bin = write_script(&trusted, "good", "#!/bin/sh\nexit 0\n");
    let outside_bin = write_script(&outside, "evil", "#!/bin/sh\nexit 0\n");

    let policy = SecurityPolicy::for_current_process();
    assert_eq!(
        resolve_trusted_executable(&trusted, "good", &policy).expect("ok"),
        fs::canonicalize(&ok_bin).expect("canon")
    );
    // Absolute path inside trusted dir allowed.
    assert!(resolve_trusted_executable(&trusted, ok_bin.to_str().expect("str"), &policy).is_ok());
    // Absolute path outside trusted dir rejected.
    assert!(
        resolve_trusted_executable(&trusted, outside_bin.to_str().expect("str"), &policy).is_err()
    );
    // Explicitly allowed extra trusted dir permits it.
    let mut extra_pol = policy.clone();
    extra_pol.allow_extra_trusted_dirs.push(outside.clone());
    assert!(
        resolve_trusted_executable(&trusted, outside_bin.to_str().expect("str"), &extra_pol)
            .is_ok()
    );
    // Relative path with '/' rejected.
    assert!(resolve_trusted_executable(&trusted, "sub/good", &policy).is_err());
    // Missing trusted dir rejected.
    assert!(resolve_trusted_executable(&td.path().join("no-such-dir"), "good", &policy).is_err());

    // Symlink executable rejected.
    let link = trusted.join("sym_evil");
    std::os::unix::fs::symlink(&outside_bin, &link).expect("symlink");
    assert!(resolve_trusted_executable(&trusted, "sym_evil", &policy).is_err());

    // Non-executable rejected.
    let noexec = trusted.join("noexec");
    fs::write(&noexec, b"hi").expect("write");
    fs::set_permissions(&noexec, fs::Permissions::from_mode(0o644)).expect("chmod");
    assert!(resolve_trusted_executable(&trusted, "noexec", &policy).is_err());

    // Group/world-writable rejected.
    let gw = write_script(&trusted, "gw", "#!/bin/sh\n");
    fs::set_permissions(&gw, fs::Permissions::from_mode(0o775)).expect("chmod");
    assert!(resolve_trusted_executable(&trusted, "gw", &policy).is_err());

    // Pure metadata checks (root-owner, setuid, non-regular, untrusted uid).
    let strict = SecurityPolicy::strict();
    assert_eq!(SecurityPolicy::for_euid(0), strict);
    assert!(verify_executable_metadata(Path::new("/x"), true, 0o755, 0, &strict).is_ok());
    assert!(verify_executable_metadata(Path::new("/x"), true, 0o755, 1000, &strict).is_err());
    assert!(verify_executable_metadata(Path::new("/x"), false, 0o755, 0, &strict).is_err());
    assert!(verify_executable_metadata(Path::new("/x"), true, 0o644, 0, &strict).is_err());
    assert!(verify_executable_metadata(Path::new("/x"), true, 0o775, 0, &strict).is_err());
    assert!(verify_executable_metadata(Path::new("/x"), true, 0o4755, 0, &strict).is_err());
    assert!(verify_executable_metadata(Path::new("/x"), true, 0o2755, 0, &strict).is_err());
    let nonroot = SecurityPolicy::for_euid(1000);
    assert!(verify_executable_metadata(Path::new("/x"), true, 0o755, 1000, &nonroot).is_ok());
    assert!(verify_executable_metadata(Path::new("/x"), true, 0o755, 2000, &nonroot).is_err());

    // Spool symlink rejected during spawn.
    let backend_dir = td.path().join("backend");
    write_script(&backend_dir, "file", "#!/bin/sh\nexit 0\n");
    let real_spool = td.path().join("real_spool");
    fs::write(&real_spool, b"abc").expect("write");
    let sym_spool = td.path().join("sym_spool");
    std::os::unix::fs::symlink(&real_spool, &sym_spool).expect("symlink");
    let sym_spec = base_spec(td.path(), sym_spool, "file", "file:///dev/null");
    assert!(sym_spec.spawn(&[]).is_err());

    // Environment sanitization.
    let mut raw_env = HashMap::new();
    raw_env.insert("LD_PRELOAD".into(), "/bad.so".into());
    raw_env.insert("LD_LIBRARY_PATH".into(), "/bad".into());
    raw_env.insert("PATH".into(), "/bad".into());
    raw_env.insert("DEVICE_URI".into(), "ipp://secret".into());
    raw_env.insert("AUTH_PASSWORD".into(), "pw".into());
    raw_env.insert(String::new(), "empty".into());
    raw_env.insert("BAD=KEY".into(), "x".into());
    raw_env.insert("NUL\0K".into(), "x".into());
    raw_env.insert("OK_K".into(), "nul\0v".into());
    raw_env.insert("SAFE_VAR".into(), "hello".into());
    let cleaned = sanitize_extra_env(&raw_env);
    assert_eq!(cleaned.len(), 1);
    assert_eq!(cleaned.get("SAFE_VAR").map(String::as_str), Some("hello"));
    assert_eq!(sanitize_env_value("a\0b"), "ab");

    // `/proc/self/status` parser
    assert_eq!(
        parse_proc_status_ids(
            "Name:\ttest\nUid:\t1000\t1001\t1001\t1001\nGid:\t100\t101\t101\t101\n"
        ),
        Some((1001, 101))
    );
    assert_eq!(parse_proc_status_ids("Name:\ttest\n"), None);
    let (euid, _egid) = current_euid_egid();
    assert_ne!(euid, u32::MAX);
}

#[test]
#[allow(clippy::too_many_lines)]
fn status_parser_and_bounded_statbuf() {
    assert_eq!(
        parse_status_line("EMERG: disk full\r\n"),
        StatusEvent::Log {
            severity: LogSeverity::Emerg,
            message: "disk full".into()
        }
    );
    assert_eq!(
        parse_status_line("ALERT: hot"),
        StatusEvent::Log {
            severity: LogSeverity::Alert,
            message: "hot".into()
        }
    );
    assert_eq!(
        parse_status_line("CRIT: fault"),
        StatusEvent::Log {
            severity: LogSeverity::Crit,
            message: "fault".into()
        }
    );
    assert_eq!(
        parse_status_line("ERROR: fail"),
        StatusEvent::Log {
            severity: LogSeverity::Error,
            message: "fail".into()
        }
    );
    assert_eq!(
        parse_status_line("WARNING: warn"),
        StatusEvent::Log {
            severity: LogSeverity::Warning,
            message: "warn".into()
        }
    );
    assert_eq!(
        parse_status_line("NOTICE: note"),
        StatusEvent::Log {
            severity: LogSeverity::Notice,
            message: "note".into()
        }
    );
    assert_eq!(
        parse_status_line("INFO: ready"),
        StatusEvent::Log {
            severity: LogSeverity::Info,
            message: "ready".into()
        }
    );
    assert_eq!(
        parse_status_line("DEBUG: trace"),
        StatusEvent::Log {
            severity: LogSeverity::Debug,
            message: "trace".into()
        }
    );
    assert_eq!(
        parse_status_line("DEBUG2: verbose"),
        StatusEvent::Log {
            severity: LogSeverity::Debug2,
            message: "verbose".into()
        }
    );
    assert_eq!(
        parse_status_line("plain text"),
        StatusEvent::Log {
            severity: LogSeverity::Debug,
            message: "plain text".into()
        }
    );

    assert_eq!(
        parse_state_changes(" +toner-low,-media-empty,none,connecting-to-device + - "),
        vec![
            StateChange::Add("toner-low".into()),
            StateChange::Remove("media-empty".into()),
            StateChange::Clear,
            StateChange::Set("connecting-to-device".into()),
        ]
    );

    assert_eq!(parse_page_event(" total 12 "), Some(PageEvent::Total(12)));
    assert_eq!(parse_page_event("total   42"), Some(PageEvent::Total(42)));
    assert_eq!(parse_page_event("total\t\t7"), Some(PageEvent::Total(7)));
    assert_eq!(
        parse_page_event("2 3"),
        Some(PageEvent::Sheet {
            page: 2,
            copies: 3,
            extra: None
        })
    );
    assert_eq!(
        parse_page_event("1  2"),
        Some(PageEvent::Sheet {
            page: 1,
            copies: 2,
            extra: None
        })
    );
    assert_eq!(
        parse_page_event("1\t\t3   media=a4  extra"),
        Some(PageEvent::Sheet {
            page: 1,
            copies: 3,
            extra: Some("media=a4  extra".into())
        })
    );
    assert_eq!(
        parse_page_event("1 1 job-billing=acme"),
        Some(PageEvent::Sheet {
            page: 1,
            copies: 1,
            extra: Some("job-billing=acme".into())
        })
    );
    assert_eq!(parse_page_event("bad"), None);
    assert_eq!(parse_page_event("   "), None);
    assert_eq!(
        parse_status_line("PAGE: bad"),
        StatusEvent::Log {
            severity: LogSeverity::Debug,
            message: "PAGE: bad".into()
        }
    );

    assert_eq!(
        parse_kv_pairs(r#"a=1 b="hello \"world\"" c='two words' d=foo\ bar bare"#),
        vec![
            ("a".into(), "1".into()),
            ("b".into(), "hello \"world\"".into()),
            ("c".into(), "two words".into()),
            ("d".into(), "foo bar".into()),
            ("bare".into(), String::new()),
        ]
    );
    assert_eq!(
        parse_status_line("ATTR: marker-colors=#000000"),
        StatusEvent::Attr(vec![("marker-colors".into(), "#000000".into())])
    );
    assert_eq!(
        parse_status_line("PPD: Duplex=DuplexNoTumble"),
        StatusEvent::Ppd(vec![("Duplex".into(), "DuplexNoTumble".into())])
    );

    // Bounded StatBuf truncates huge lines without OOM and recovers on next newline.
    let sb = StatBuf::new(24);
    let input = format!("INFO: {}\nWARNING: ok\r\nDEBUG: tail", "x".repeat(200));
    let mut seen = Vec::new();
    let count = sb
        .read_all(input.as_bytes(), |ev, raw| seen.push((ev, raw)))
        .expect("read_all");
    assert_eq!(count, 3);
    assert_eq!(seen[0].1.len(), 24);
    assert_eq!(
        seen[1].0,
        StatusEvent::Log {
            severity: LogSeverity::Warning,
            message: "ok".into()
        }
    );
    assert_eq!(
        seen[2].0,
        StatusEvent::Log {
            severity: LogSeverity::Debug,
            message: "tail".into()
        }
    );
}

#[test]
fn backchannel_and_sidechannel_protocol_and_ipc() {
    assert_eq!(CUPS_BC_FD, 3);
    assert_eq!(CUPS_SC_FD, 4);

    // Backchannel pipe
    let mut bc = BackChannel::new().expect("backchannel");
    assert!(bc.read_fd() >= 0);
    assert!(bc.write_fd() >= 0);
    let _ = bc.reader();
    let _ = bc.writer();
    bc.write_all(b"printer-ack").expect("write");
    let mut buf = [0u8; 32];
    let n = bc.read(&mut buf).expect("read");
    assert_eq!(&buf[..n], b"printer-ack");
    let (_r, _w) = bc.split();

    // Sidechannel enum round-trips
    for v in 0..=8u8 {
        let cmd = SideChannelCommand::from_u8(v).expect("valid cmd");
        assert_eq!(cmd.as_u8(), v);
    }
    assert_eq!(SideChannelCommand::from_u8(99), None);

    for v in 0..=7u8 {
        let st = SideChannelStatus::from_u8(v).expect("valid status");
        assert_eq!(st.as_u8(), v);
    }
    assert_eq!(SideChannelStatus::from_u8(99), None);

    // Codec edge cases
    let msg = SideChannelMessage::response(
        SideChannelCommand::GetDeviceId,
        SideChannelStatus::Ok,
        b"MFG:ACME;MDL:Laser;".to_vec(),
    );
    let wire = msg.encode().expect("encode");
    assert_eq!(SideChannelMessage::decode(&wire).expect("decode"), msg);

    let too_big = SideChannelMessage::request(SideChannelCommand::SnmpGet, vec![0u8; 70_000]);
    assert!(too_big.encode().is_err());
    assert!(SideChannelMessage::decode(&[1, 2]).is_err());
    assert!(SideChannelMessage::decode(&[99, 0, 0, 0]).is_err());
    assert!(SideChannelMessage::decode(&[1, 99, 0, 0]).is_err());
    assert!(SideChannelMessage::decode(&[1, 0, 0, 5, 1, 2]).is_err());

    // Live AF_UNIX SOCK_DGRAM socketpair request/response
    let sc = SideChannel::new().expect("sidechannel");
    assert!(sc.filter_end().raw_fd() >= 0);
    assert!(sc.backend_end().raw_fd() >= 0);
    let (filter_end, backend_end) = sc.split();

    let server = std::thread::spawn(move || {
        let req = backend_end
            .recv(Some(Duration::from_secs(2)))
            .expect("recv req");
        assert_eq!(req.command, SideChannelCommand::GetDeviceId);
        let resp = SideChannelMessage::response(
            SideChannelCommand::GetDeviceId,
            SideChannelStatus::Ok,
            b"ID=123".to_vec(),
        );
        backend_end.send(&resp).expect("send resp");

        // Second request: intentionally send mismatched command to test validation.
        let _req2 = backend_end
            .recv(Some(Duration::from_secs(2)))
            .expect("recv req2");
        backend_end
            .send(&SideChannelMessage::response(
                SideChannelCommand::SoftReset,
                SideChannelStatus::Ok,
                Vec::new(),
            ))
            .expect("send mismatch");
    });

    let reply = filter_end
        .do_request(SideChannelCommand::GetDeviceId, b"", Duration::from_secs(2))
        .expect("do_request");
    assert_eq!(reply.status, SideChannelStatus::Ok);
    assert_eq!(reply.data, b"ID=123");

    let mismatch = filter_end.do_request(SideChannelCommand::GetState, b"", Duration::from_secs(2));
    assert!(mismatch.is_err());
    server.join().expect("join");
}

struct MockOps {
    ids: (u32, u32),
    nice_err: Option<io::ErrorKind>,
    fail_drop: bool,
    dropped: Option<(u32, u32)>,
    nnp: bool,
    ll_status: LandlockStatus,
    ll_rules: usize,
    ll_net: Option<NetworkPolicy>,
    seccomp_called: bool,
}

impl SandboxOps for MockOps {
    fn current_euid_egid(&self) -> (u32, u32) {
        self.ids
    }
    fn set_umask(&mut self, _mask: u32) -> u32 {
        0o022
    }
    fn set_nice(&mut self, _nice: i32) -> io::Result<()> {
        match self.nice_err {
            Some(k) => Err(io::Error::new(k, "nice err")),
            None => Ok(()),
        }
    }
    fn set_rlimits(&mut self, _limits: &Rlimits) -> io::Result<()> {
        Ok(())
    }
    fn drop_privileges(&mut self, uid: u32, gid: u32, _u: Option<&str>) -> io::Result<()> {
        if self.fail_drop {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "drop fail"));
        }
        self.dropped = Some((uid, gid));
        Ok(())
    }
    fn set_no_new_privs(&mut self) -> io::Result<()> {
        self.nnp = true;
        Ok(())
    }
    fn apply_landlock_with_net(
        &mut self,
        rules: &[LandlockRule],
        net: NetworkPolicy,
    ) -> io::Result<LandlockStatus> {
        self.ll_rules = rules.len();
        self.ll_net = Some(net);
        Ok(self.ll_status)
    }
    fn apply_network_seccomp(&mut self) -> io::Result<SeccompStatus> {
        self.seccomp_called = true;
        Ok(SeccompStatus::Enforced)
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn sandbox_rules_ops_exit_codes_and_ppd_options() {
    // Landlock rule builder across all modes (SBX-02, SBX-05, SBX-06)
    let ctx = LandlockContext {
        server_bin: Some(PathBuf::from("/usr/lib/cups")),
        data_dir: Some(PathBuf::from("/usr/share/cups")),
        server_root: Some(PathBuf::from("/etc/cups")),
        cache_dir: Some(PathBuf::from("/var/cache/cups")),
        temp_dir: Some(PathBuf::from("/var/spool/cups/tmp")),
        spool_file: Some(PathBuf::from("/var/spool/cups/d00001-001")),
        ppd_file: Some(PathBuf::from("/etc/cups/ppd/p.ppd")),
        extra_read_paths: vec![PathBuf::from("/opt/fonts")],
        extra_write_paths: vec![PathBuf::from("/var/tmp/cups-extra")],
        allow_device_write: true,
        device_uri: Some("serial:/dev/ttyUSB0?baud=115200".into()),
        device_paths: vec![PathBuf::from("/dev/lp0"), PathBuf::from("/dev/mem")],
        allow_network: false,
    };
    assert_eq!(
        build_landlock_rules(Sandboxing::Off, false, &ctx),
        Vec::new()
    );
    let strict_filter = build_landlock_rules(Sandboxing::Strict, false, &ctx);
    assert!(!strict_filter.iter().any(|r| r.path == Path::new("/dev")));
    assert!(!strict_filter
        .iter()
        .any(|r| r.path == Path::new("/dev/ttyUSB0")));
    assert!(!strict_filter.iter().any(|r| r.path == Path::new("/etc")));
    // SBX-05: Strict must NOT grant blanket `/etc/cups`, only `ppd/` and `interfaces/`.
    assert!(!strict_filter
        .iter()
        .any(|r| r.path == Path::new("/etc/cups")));
    assert!(strict_filter
        .iter()
        .any(|r| r.path == Path::new("/etc/cups/ppd")));

    let strict_backend = build_landlock_rules(Sandboxing::Strict, true, &ctx);
    // SBX-02: NEVER blanket `/dev` or `/dev/mem`; ONLY narrow allowlisted nodes.
    assert!(!strict_backend.iter().any(|r| r.path == Path::new("/dev")));
    assert!(!strict_backend
        .iter()
        .any(|r| r.path == Path::new("/dev/mem")));
    assert!(strict_backend
        .iter()
        .any(|r| r.path == Path::new("/dev/ttyUSB0")));
    assert!(strict_backend
        .iter()
        .any(|r| r.path == Path::new("/dev/lp0")));

    // SBX-05: Relaxed must NOT grant blanket `/etc` or `/var/lib`.
    let relaxed = build_landlock_rules(Sandboxing::Relaxed, false, &ctx);
    assert!(!relaxed.iter().any(|r| r.path == Path::new("/etc")));
    assert!(!relaxed.iter().any(|r| r.path == Path::new("/var/lib")));
    assert!(relaxed
        .iter()
        .any(|r| r.path == Path::new("/etc/ghostscript")));
    assert!(relaxed
        .iter()
        .any(|r| r.path == Path::new("/var/lib/ghostscript")));

    // SBX-06: paths containing `.` or `..` are rejected/omitted.
    assert!(!is_clean_abs_rule_path(Path::new("/tmp/../etc")));
    assert!(!is_clean_abs_rule_path(Path::new("/tmp/./etc")));
    assert!(is_clean_abs_rule_path(Path::new("/tmp/safe")));
    let bad_ctx = LandlockContext {
        temp_dir: Some(PathBuf::from("/tmp/../etc")),
        extra_read_paths: vec![PathBuf::from("/var/./secret")],
        ..LandlockContext::default()
    };
    let bad_rules = build_landlock_rules(Sandboxing::Strict, false, &bad_ctx);
    assert!(!bad_rules.iter().any(|r| r.path == Path::new("/tmp/../etc")));
    assert!(!bad_rules
        .iter()
        .any(|r| r.path == Path::new("/var/./secret")));
    // BUG-118: Unclean explicit `temp_dir` MUST NOT fall back to `/tmp`!
    assert!(!bad_rules.iter().any(|r| r.path == Path::new("/tmp")));

    // SBX-02: resolve_backend_device_paths & is_allowed_backend_device_path
    assert!(is_allowed_backend_device_path(Path::new("/dev/ttyS0")));
    assert!(is_allowed_backend_device_path(Path::new("/dev/usb")));
    assert!(!is_allowed_backend_device_path(Path::new("/dev")));
    assert!(!is_allowed_backend_device_path(Path::new("/dev/mem")));
    assert!(!is_allowed_backend_device_path(Path::new("/dev/kmsg")));
    assert!(!is_allowed_backend_device_path(Path::new("/dev/sda")));
    assert_eq!(
        resolve_backend_device_paths("parallel:///dev/parport0"),
        vec![PathBuf::from("/dev/parport0")]
    );
    assert_eq!(
        resolve_backend_device_paths("usb:///dev/usb/lp1"),
        vec![PathBuf::from("/dev/usb/lp1")]
    );
    assert_eq!(
        resolve_backend_device_paths("usb://Brother/HL-L2350DW"),
        vec![PathBuf::from("/dev/usb"), PathBuf::from("/dev/bus/usb")]
    );
    assert_eq!(
        resolve_backend_device_paths("serial:/dev/mem"),
        Vec::<PathBuf>::new()
    );
    assert_eq!(
        resolve_backend_device_paths("ipp://printer.local/ipp/print"),
        Vec::<PathBuf>::new()
    );
    // BUG-118: allow_device_write == false MUST NOT grant /dev rules even when device_uri is set.
    let usb_denied_ctx = LandlockContext {
        allow_device_write: false,
        device_uri: Some("usb://HP/LaserJet".into()),
        device_paths: vec![PathBuf::from("/dev/lp0")],
        ..LandlockContext::default()
    };
    let usb_denied_rules = build_landlock_rules(Sandboxing::Strict, true, &usb_denied_ctx);
    assert!(!usb_denied_rules
        .iter()
        .any(|r| r.path == Path::new("/dev/usb")));
    assert!(!usb_denied_rules
        .iter()
        .any(|r| r.path == Path::new("/dev/lp0")));

    let usb_ctx = LandlockContext {
        allow_device_write: true,
        device_uri: Some("usb://HP/LaserJet".into()),
        ..LandlockContext::default()
    };
    let usb_rules = build_landlock_rules(Sandboxing::Strict, true, &usb_ctx);
    assert!(usb_rules.iter().any(|r| r.path == Path::new("/dev/usb")));
    assert!(!usb_rules.iter().any(|r| r.path == Path::new("/dev")));

    // SBX-01: network backend scheme detection & stage profile names
    assert!(is_network_backend_scheme("ipp"));
    assert!(is_network_backend_scheme("ipps"));
    assert!(is_network_backend_scheme("socket"));
    assert!(is_network_backend_scheme("lpd"));
    assert!(is_network_backend_scheme("dnssd"));
    assert!(!is_network_backend_scheme("usb"));
    assert!(!is_network_backend_scheme("serial"));
    assert!(!is_network_backend_scheme("file"));

    assert_eq!(sandbox_profile_name(Sandboxing::Off, false), "none");
    assert_eq!(sandbox_profile_name(Sandboxing::Off, true), "off-backend");
    assert_eq!(sandbox_profile_name(Sandboxing::Relaxed, false), "relaxed");
    assert_eq!(
        sandbox_profile_name(Sandboxing::Relaxed, true),
        "relaxed-backend"
    );
    assert_eq!(sandbox_profile_name(Sandboxing::Strict, false), "strict");
    assert_eq!(
        sandbox_profile_name(Sandboxing::Strict, true),
        "strict-backend"
    );
    assert_eq!(
        sandbox_profile_name_for_stage(Sandboxing::Strict, true, true),
        "strict-net-backend"
    );
    assert_eq!(
        sandbox_profile_name_for_stage(Sandboxing::Relaxed, true, true),
        "relaxed-net-backend"
    );
    // Filters NEVER get a network profile even if allow_network=true is passed.
    assert_eq!(
        sandbox_profile_name_for_stage(Sandboxing::Strict, false, true),
        "strict"
    );

    let exec_args = build_cups_exec_args(
        "strict",
        7,
        7,
        -5,
        Path::new("/usr/lib/cups/filter/f1"),
        "myprinter",
        &["1".into(), "alice".into()],
    );
    assert_eq!(
        exec_args,
        vec![
            "strict",
            "7",
            "7",
            "0",
            "/usr/lib/cups/filter/f1",
            "myprinter",
            "1",
            "alice"
        ]
    );

    // SandboxConfig + SpawnOptions from cups_config::Config (incl. SBX-03 Group 0 handling)
    let mut cfg = Config {
        cupsd: CupsdConfig::defaults(),
        files: CupsFilesConfig::defaults(),
    };
    cfg.cupsd.filter_nice = 10;
    cfg.files.sandboxing = Sandboxing::Relaxed;
    let scfg = SandboxConfig::from_cups_config(&cfg);
    assert_eq!(scfg.mode, Sandboxing::Relaxed);
    assert_eq!(scfg.nice, 10);
    assert!(!scfg.allow_device_write);
    let sopts = SpawnOptions::from_cups_config(&cfg);
    assert_eq!(sopts.sandbox.mode, Sandboxing::Relaxed);

    // SBX-03: non-root User with `Group 0` does NOT collapse gid to `None`!
    cfg.files.user = 65_534;
    cfg.files.group = 0;
    let scfg_grp0 = SandboxConfig::from_cups_config(&cfg);
    assert_eq!(scfg_grp0.uid, Some(65_534));
    assert!(
        scfg_grp0.gid.is_some(),
        "non-root uid with Group 0 must resolve primary gid or preserve Some(0), never None"
    );
    // Unresolvable non-root UID with `Group 0` yields `Some(0)` -> fails closed!
    cfg.files.user = 999_991;
    cfg.files.group = 0;
    let scfg_unres = SandboxConfig::from_cups_config(&cfg);
    assert_eq!(scfg_unres.uid, Some(999_991));
    assert_eq!(scfg_unres.gid, Some(0));
    assert!(validate_stage_privilege_drop(0, false, &scfg_unres, true).is_err());

    // SBX-05: Shipped data/cups-files.conf.default defaults to Sandboxing Strict!
    let shipped =
        fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../data/cups-files.conf.default"))
            .expect("read data/cups-files.conf.default");
    let (shipped_cfg, _, _) = cups_config::parse_cups_files_conf(
        shipped.as_slice(),
        "cups-files.conf.default",
        "/etc/cups",
    );
    assert_eq!(shipped_cfg.sandboxing, Sandboxing::Strict);

    // Mock SandboxOps covering root privdrop, network confinement, SBX-03 gid 0, SBX-08 Landlock unsupported
    let mut sb_cfg = SandboxConfig {
        mode: Sandboxing::Strict,
        uid: Some(7),
        gid: Some(7),
        username: Some("lp".into()),
        nice: 5,
        ..SandboxConfig::default()
    };

    // Root mode -> drops privileges cleanly, enforces Landlock DenyAll + network seccomp.
    let mut ops_root = MockOps {
        ids: (0, 0),
        nice_err: None,
        fail_drop: false,
        dropped: None,
        nnp: false,
        ll_status: LandlockStatus::Enforced { abi: 5 },
        ll_rules: 0,
        ll_net: None,
        seccomp_called: false,
    };
    let rep = apply_sandbox_with_ops(&sb_cfg, false, &ctx, &mut ops_root).expect("root sandbox");
    assert!(rep.privdrop_applied);
    assert!(!rep.privdrop_skipped_unprivileged);
    assert!(rep.no_new_privs_applied);
    assert!(rep.rlimits_applied);
    assert!(!rep.landlock_degraded);
    assert_eq!(
        rep.landlock_status,
        Some(LandlockStatus::Enforced { abi: 5 })
    );
    assert_eq!(ops_root.ll_net, Some(NetworkPolicy::DenyAll));
    assert!(ops_root.seccomp_called);
    assert_eq!(rep.seccomp_net_status, Some(SeccompStatus::Enforced));
    assert_eq!(ops_root.dropped, Some((7, 7)));

    // SBX-01: Network backend with allow_network=true -> AllowAll and no net seccomp.
    let mut net_ctx = ctx.clone();
    net_ctx.allow_network = true;
    ops_root.seccomp_called = false;
    ops_root.ll_net = None;
    let rep_net =
        apply_sandbox_with_ops(&sb_cfg, true, &net_ctx, &mut ops_root).expect("net backend");
    assert_eq!(ops_root.ll_net, Some(NetworkPolicy::AllowAll));
    assert!(!ops_root.seccomp_called);
    assert_eq!(rep_net.seccomp_net_status, None);

    // SBX-03: Root mode with non-root uid and gid None or Some(0) fails closed!
    let mut gid0_cfg = sb_cfg.clone();
    gid0_cfg.gid = Some(0);
    assert!(apply_sandbox_with_ops(&gid0_cfg, false, &ctx, &mut ops_root).is_err());
    gid0_cfg.gid = None;
    assert!(apply_sandbox_with_ops(&gid0_cfg, false, &ctx, &mut ops_root).is_err());

    // SBX-08: Root mode + Strict + Landlock Unsupported fails closed!
    ops_root.ll_status = LandlockStatus::Unsupported;
    assert_eq!(
        apply_sandbox_with_ops(&sb_cfg, false, &ctx, &mut ops_root)
            .unwrap_err()
            .kind(),
        io::ErrorKind::Unsupported
    );
    ops_root.ll_status = LandlockStatus::Enforced { abi: 5 };

    // Root mode failing privdrop -> fails closed.
    ops_root.fail_drop = true;
    assert!(apply_sandbox_with_ops(&sb_cfg, false, &ctx, &mut ops_root).is_err());

    // Unprivileged mode -> skips privdrop gracefully, handles nice EACCES, enforces NNP + Landlock.
    let mut ops_user = MockOps {
        ids: (1000, 1000),
        nice_err: Some(io::ErrorKind::PermissionDenied),
        fail_drop: false,
        dropped: None,
        nnp: false,
        ll_status: LandlockStatus::Enforced { abi: 5 },
        ll_rules: 0,
        ll_net: None,
        seccomp_called: false,
    };
    let rep_u = apply_sandbox_with_ops(&sb_cfg, true, &ctx, &mut ops_user).expect("user sandbox");
    assert!(!rep_u.nice_applied);
    assert!(!rep_u.privdrop_applied);
    assert!(rep_u.privdrop_skipped_unprivileged);
    assert!(rep_u.no_new_privs_applied);
    assert!(ops_user.nnp);

    // SBX-08: Unprivileged Strict with Landlock Unsupported degrades with `landlock_degraded=true`
    // unless `require_landlock=true` (in which case it fails closed!).
    ops_user.ll_status = LandlockStatus::Unsupported;
    ops_user.nice_err = None;
    let rep_deg = apply_sandbox_with_ops(&sb_cfg, false, &ctx, &mut ops_user).expect("degraded");
    assert!(rep_deg.landlock_degraded);
    assert_eq!(rep_deg.landlock_status, Some(LandlockStatus::Unsupported));
    let mut req_ll_cfg = sb_cfg.clone();
    req_ll_cfg.require_landlock = true;
    assert_eq!(
        apply_sandbox_with_ops(&req_ll_cfg, false, &ctx, &mut ops_user)
            .unwrap_err()
            .kind(),
        io::ErrorKind::Unsupported
    );
    ops_user.ll_status = LandlockStatus::Enforced { abi: 5 };

    // Non-EACCES nice error propagates.
    ops_user.nice_err = Some(io::ErrorKind::InvalidInput);
    assert!(apply_sandbox_with_ops(&sb_cfg, false, &ctx, &mut ops_user).is_err());

    // Sandboxing::Off + rlimits: None skips NNP/Landlock/seccomp/rlimits.
    sb_cfg.mode = Sandboxing::Off;
    sb_cfg.rlimits = None;
    sb_cfg.uid = Some(1000);
    sb_cfg.gid = Some(1000);
    ops_user.nice_err = None;
    ops_user.seccomp_called = false;
    let rep_off = apply_sandbox_with_ops(&sb_cfg, false, &ctx, &mut ops_user).expect("off");
    assert!(!rep_off.rlimits_applied);
    assert!(!rep_off.privdrop_skipped_unprivileged);
    assert!(!rep_off.no_new_privs_applied);
    assert_eq!(rep_off.landlock_status, None);
    assert_eq!(rep_off.seccomp_net_status, None);
    assert!(!ops_user.seccomp_called);

    // Default temp_dir fallback in build_landlock_rules
    let default_ctx = LandlockContext::default();
    let default_rules = build_landlock_rules(Sandboxing::Strict, false, &default_ctx);
    assert!(default_rules.iter().any(|r| r.path == Path::new("/tmp")));

    // Live OsSandboxOps & apply_current_process_sandbox (safe no-op Off mode, restores umask).
    let mut os_ops = OsSandboxOps;
    let (live_u, live_g) = os_ops.current_euid_egid();
    assert_ne!(live_u, u32::MAX);
    assert!(os_ops.set_rlimits(&Rlimits::default()).is_ok());
    assert!(os_ops.drop_privileges(0, 0, None).is_err());
    let live_off_cfg = SandboxConfig {
        mode: Sandboxing::Off,
        uid: Some(live_u),
        gid: Some(live_g),
        rlimits: None,
        umask: 0o077,
        ..SandboxConfig::default()
    };
    let live_rep =
        apply_current_process_sandbox(&live_off_cfg, false, &default_ctx).expect("live off");
    let _ = os_ops.set_umask(live_rep.umask_prev); // restore test process umask
    assert_eq!(live_rep.landlock_status, None);

    // BackendExit classification
    let cases = [
        (
            0,
            BackendExit::Ok,
            true,
            false,
            false,
            false,
            false,
            "job-completed-successfully",
        ),
        (
            1,
            BackendExit::Failed,
            false,
            false,
            false,
            false,
            false,
            "job-aborted-by-system",
        ),
        (
            2,
            BackendExit::AuthRequired,
            false,
            false,
            false,
            true,
            false,
            "cups-held-for-authentication",
        ),
        (
            3,
            BackendExit::Hold,
            false,
            false,
            false,
            true,
            false,
            "job-hold-until-specified",
        ),
        (
            4,
            BackendExit::Stop,
            false,
            false,
            true,
            false,
            false,
            "job-aborted-by-system",
        ),
        (
            5,
            BackendExit::Cancel,
            false,
            false,
            false,
            false,
            true,
            "job-canceled-at-device",
        ),
        (
            6,
            BackendExit::Retry,
            false,
            true,
            false,
            false,
            false,
            "job-restartable",
        ),
        (
            7,
            BackendExit::RetryCurrent,
            false,
            true,
            false,
            false,
            false,
            "job-restartable",
        ),
        (
            42,
            BackendExit::Unknown(42),
            false,
            false,
            false,
            false,
            false,
            "job-aborted-by-system",
        ),
    ];
    for (code, expected, ok, retry, stop, hold, cancel, reason) in cases {
        let ex = BackendExit::from_code(code);
        assert_eq!(ex, expected);
        assert_eq!(ex.is_ok(), ok);
        assert_eq!(ex.should_retry(), retry);
        assert_eq!(ex.should_stop_printer(), stop);
        assert_eq!(ex.should_hold_job(), hold);
        assert_eq!(ex.should_cancel_job(), cancel);
        assert_eq!(ex.ipp_job_state_reason(), reason);
    }
    assert_eq!(
        BackendExit::Signal(9).ipp_job_state_reason(),
        "job-aborted-by-system"
    );
    let p_exit = PipelineExit {
        backend: BackendExit::Ok,
        filters: vec![
            FilterExit {
                index: 0,
                pid: 100,
                code: Some(0),
                signal: None,
            },
            FilterExit {
                index: 1,
                pid: 101,
                code: Some(1),
                signal: None,
            },
        ],
    };
    assert!(!p_exit.is_ok());

    // PPD filter parsing & option formatting
    let ppd = r#"
*PPD-Adobe: "4.3"
*cupsFilter: "application/vnd.cups-raster 50 rastertofoo"
*cupsFilter2: "application/pdf application/vnd.cups-pdf 10 pdftopdf"
*cupsFilter: "application/octet-stream 0 -"
*cupsFilter: "application/pdf 10 ../evil"
*cupsFilter: "invalid-mime 10 foo"
*cupsFilter: "application/pdf notanumber foo"
*cupsFilter: "too short"
*cupsFilter2: "too short 1"
*cupsFilter no-colon
"#;
    let parsed = parse_ppd_filters(ppd);
    assert_eq!(
        parsed,
        vec![
            PpdFilter {
                src: "application/vnd.cups-raster".into(),
                dst: "application/vnd.cups-raw".into(),
                cost: 50,
                program: "rastertofoo".into(),
            },
            PpdFilter {
                src: "application/pdf".into(),
                dst: "application/vnd.cups-pdf".into(),
                cost: 10,
                program: "pdftopdf".into(),
            },
            PpdFilter {
                src: "application/octet-stream".into(),
                dst: "application/vnd.cups-raw".into(),
                cost: 0,
                program: "-".into(),
            },
        ]
    );

    let formatted = format_job_options(&[
        ("media".into(), "iso_a4".into()),
        ("job-sheets".into(), "top \"secret\" \\x".into()),
        ("landscape".into(), String::new()),
        (String::new(), "ignored".into()),
    ]);
    assert_eq!(
        formatted,
        r#"media=iso_a4 job-sheets="top \"secret\" \\x" landscape"#
    );

    // Root privilege-drop & fail-closed validation (no supplementary group leak / no root filter).
    let strict_root_filter = SandboxConfig {
        mode: Sandboxing::Strict,
        uid: None,
        gid: None,
        ..SandboxConfig::default()
    };
    assert!(validate_stage_privilege_drop(0, false, &strict_root_filter, true).is_err());
    assert!(validate_stage_privilege_drop(0, false, &strict_root_filter, false).is_err());
    // Root backend under Strict requires cups-exec; allowed when cups-exec is present.
    assert!(validate_stage_privilege_drop(0, true, &strict_root_filter, false).is_err());
    assert!(validate_stage_privilege_drop(0, true, &strict_root_filter, true).is_ok());

    let strict_dropped = SandboxConfig {
        mode: Sandboxing::Strict,
        uid: Some(7),
        gid: Some(7),
        ..SandboxConfig::default()
    };
    // Without cups-exec, dropping from root is refused so root's supplementary group 0 cannot leak.
    assert!(validate_stage_privilege_drop(0, false, &strict_dropped, false).is_err());
    assert!(validate_stage_privilege_drop(0, false, &strict_dropped, true).is_ok());

    let off_with_drop = SandboxConfig {
        mode: Sandboxing::Off,
        uid: Some(7),
        gid: Some(7),
        ..SandboxConfig::default()
    };
    assert!(validate_stage_privilege_drop(0, false, &off_with_drop, false).is_err());
    assert!(validate_stage_privilege_drop(0, false, &off_with_drop, true).is_ok());

    let off_no_drop = SandboxConfig {
        mode: Sandboxing::Off,
        uid: None,
        gid: None,
        ..SandboxConfig::default()
    };
    assert!(validate_stage_privilege_drop(0, false, &off_no_drop, false).is_ok());
    assert!(validate_stage_privilege_drop(1000, false, &strict_root_filter, false).is_ok());
}

#[test]
fn verbose_backend_stdout_never_deadlocks_default_or_uncaptured_wait() {
    let td = TestDir::new("stdout-deadlock");
    install_mock_cups_exec(td.path());
    let backend_dir = td.path().join("backend");
    let spool = td.path().join("spool");
    fs::write(&spool, b"hi").expect("write");

    // Backend writes 128 KiB (> Linux 64 KiB pipe buffer) to stdout.
    write_script(
        &backend_dir,
        "noisy",
        "#!/bin/sh\ndd if=/dev/zero bs=1024 count=128 2>/dev/null\nexit 0\n",
    );

    let spec = base_spec(td.path(), spool, "noisy", "noisy://host");

    // 1. Default (`capture_backend_stdout == false`): stdout goes to /dev/null -> never deadlocks.
    let mut pipe1 = spec.spawn(&[]).expect("spawn default");
    assert!(pipe1.take_backend_stdout().is_none());
    let exit1 = pipe1.wait_all().expect("wait default");
    assert!(exit1.is_ok());

    // 2. Opted-in (`capture_backend_stdout == true`) where caller calls `wait_all()` without
    //    draining stdout: `wait_all` closes pipe first -> backend gets SIGPIPE/EPIPE, never hangs.
    let opts = SpawnOptions {
        capture_backend_stdout: true,
        ..SpawnOptions::default()
    };
    let pipe2 = spec.spawn_with_options(&[], &opts).expect("spawn captured");
    let _exit2 = pipe2.wait_all().expect("wait captured without draining");
}

#[test]
#[allow(clippy::too_many_lines)]
fn crypto_01_12_env_sanitization_and_euid() {
    // CRYPTO-01: current_euid_egid delegates to yindle-sys (never u32::MAX fallback).
    let (u, g) = current_euid_egid();
    assert_eq!((u, g), sys::current_euid_egid());
    assert_ne!(u, u32::MAX);
    assert_ne!(g, u32::MAX);

    // CRYPTO-12: CR/LF + NUL stripped from env values.
    assert_eq!(sanitize_env_value("hello\r\nworld\n\r\0!"), "helloworld!");

    // CRYPTO-12: strict POSIX env key validation.
    assert!(is_valid_env_name("SAFE_VAR_1"));
    assert!(is_valid_env_name("_UNDERSCORE"));
    for bad_key in [
        "",
        "1DIGIT",
        "HAS SPACE",
        "HAS=EQ",
        "HAS\0NUL",
        "HAS\nNL",
        "BASH_FUNC_foo%%",
        "BAD-DASH",
    ] {
        assert!(
            !is_valid_env_name(bad_key),
            "expected invalid key {bad_key:?}"
        );
    }

    // CRYPTO-12: comprehensive prohibited env denylist.
    for bad in [
        "DYLD_INSERT_LIBRARIES",
        "DYLD_LIBRARY_PATH",
        "DYLD_FRAMEWORK_PATH",
        "DYLD_FORCE_FLAT_NAMESPACE",
        "LD_PRELOAD",
        "BASH_FUNC_myfn",
        "GLIBC_TUNABLES",
        "MALLOC_TRACE",
        "GETCONF_DIR",
        "HOSTALIASES",
        "LOCPATH",
        "NLSPATH",
        "RES_OPTIONS",
        "RESOLV_HOST_CONF",
        "OPENSSL_CONF",
        "OPENSSL_ENGINES",
        "OPENSSL_MODULES",
        "GS_OPTIONS",
        "GS_LIB",
        "PERL5OPT",
        "PERLLIB",
        "PYTHONSTARTUP",
        "PYTHONHOME",
        "PYTHONUSERBASE",
        "RUBYOPT",
        "SHELLOPTS",
        "PS4",
        "CDPATH",
        "ZDOTDIR",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "CUPS_CA_BUNDLE",
        "CUPS_IPP_ALLOW_CLEARTEXT_AUTH",
        "YINDLE_MTLS_CA",
        "YINDLE_MTLS_REQUIRE",
        "PRESSWORK_MTLS_CA",
        "PRESSWORK_MTLS_REQUIRE",
        "YINDLE_REQUIRE_LANDLOCK",
        "FPATH",
        "PROMPT_COMMAND",
        "CURL_HOME",
    ] {
        assert!(
            is_prohibited_pipeline_env(bad),
            "expected {bad} to be prohibited"
        );
        assert!(
            is_prohibited_pipeline_env(&bad.to_ascii_lowercase()),
            "expected lowercase {bad} to be prohibited"
        );
    }

    let mut raw = HashMap::new();
    raw.insert("DYLD_INSERT_LIBRARIES".into(), "/evil.dylib".into());
    raw.insert("GLIBC_TUNABLES".into(), "glibc.malloc.check=1".into());
    raw.insert("OPENSSL_CONF".into(), "/tmp/evil.cnf".into());
    raw.insert("GS_OPTIONS".into(), "-dNOSAFER".into());
    raw.insert("YINDLE_MTLS_CA".into(), "/tmp/ca.pem".into());
    raw.insert("BAD KEY".into(), "1".into());
    raw.insert("OK_VAR".into(), "line1\r\nline2".into());
    let clean = sanitize_extra_env(&raw);
    assert_eq!(clean.len(), 1);
    assert_eq!(clean.get("OK_VAR").map(String::as_str), Some("line1line2"));

    // build_stage_env strips CR/LF from PRINTER_INFO, PRINTER_LOCATION, CUPS_DOCUMENT_NAME, USER.
    let td = TestDir::new("env-crlf");
    let mut spec = base_spec(td.path(), td.path().join("d"), "ipp", "ipp://h/p");
    spec.username = "alice\r\nbob".into();
    let opts = SpawnOptions {
        printer_info: Some("Info\r\nInjected".into()),
        printer_location: Some("Floor\n2".into()),
        document_name: Some("doc\rname\n.pdf".into()),
        ..SpawnOptions::default()
    };
    let env = spec.build_stage_env("text/plain", "application/pdf", false, &opts);
    assert_eq!(env.get("USER").map(String::as_str), Some("alicebob"));
    assert_eq!(
        env.get("PRINTER_INFO").map(String::as_str),
        Some("InfoInjected")
    );
    assert_eq!(
        env.get("PRINTER_LOCATION").map(String::as_str),
        Some("Floor2")
    );
    assert_eq!(
        env.get("CUPS_DOCUMENT_NAME").map(String::as_str),
        Some("docname.pdf")
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn crypto_13_14_35_36_sandboxing_upg_dir_chain_and_backend_match() {
    let td = TestDir::new("crypto-13-14-35-36");
    let filter_dir = td.path().join("filter");
    let backend_dir = td.path().join("backend");
    let spool = td.path().join("d00001-001");
    fs::write(&spool, b"abc").expect("write spool");

    write_script(&filter_dir, "f1", "#!/bin/sh\ncat \"$6\"\n");
    write_script(&backend_dir, "file", "#!/bin/sh\ncat >/dev/null\n");
    write_script(&backend_dir, "ipp", "#!/bin/sh\ncat >/dev/null\n");

    let chain = vec![Conv {
        src: "text/plain".into(),
        dst: "application/vnd.cups-raw".into(),
        cost: 10,
        program: "f1".into(),
    }];

    // CRYPTO-36: Mismatched `backend` vs `device_uri` scheme rejected with InvalidInput.
    let mismatch_spec = base_spec(td.path(), spool.clone(), "file", "ipp://printer.local/ipp");
    let mut off_opts = SpawnOptions::default();
    off_opts.sandbox.mode = Sandboxing::Off;
    let err = mismatch_spec
        .spawn_with_options(&chain, &off_opts)
        .err()
        .expect("mismatch must fail");
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

    // CRYPTO-13 (part 1): Non-root `Sandboxing::Strict` MUST fail closed when cups-exec is missing.
    let spec = base_spec(td.path(), spool.clone(), "file", "file:///dev/null");
    let strict_err = spec
        .spawn_with_options(&chain, &SpawnOptions::default())
        .err()
        .expect("strict without cups-exec must fail");
    assert_eq!(strict_err.kind(), io::ErrorKind::PermissionDenied);

    // CRYPTO-13 (part 1b + part 2): Auto-discovers daemon/cups-exec for non-root,
    // propagates YINDLE_REQUIRE_LANDLOCK=1 and custom SandboxConfig overrides via profile file.
    let log_file = td.path().join("exec.log");
    write_script(
        &td.path().join("daemon"),
        "cups-exec",
        &format!(
            r#"#!/bin/sh
set -eu
profile="$1"; uid="$2"; gid="$3"; nice="$4"; prog="$5"; argv0="$6"
shift 6
printf 'profile=%s req_ll=%s\n' "$profile" "${{YINDLE_REQUIRE_LANDLOCK:-0}}" >> "{0}"
if [ -f "$profile" ]; then
    cat "$profile" >> "{0}"
fi
exec "$prog" "$@"
"#,
            log_file.display()
        ),
    );

    let mut custom_opts = SpawnOptions::default();
    custom_opts.sandbox.mode = Sandboxing::Strict;
    custom_opts.sandbox.require_landlock = true;
    custom_opts.sandbox.umask = 0o027;
    custom_opts
        .sandbox
        .extra_read_paths
        .push(PathBuf::from("/opt/custom-ro"));
    custom_opts
        .sandbox
        .extra_write_paths
        .push(PathBuf::from("/var/tmp/custom-rw"));
    custom_opts.temp_dir = Some(td.path().to_path_buf());
    assert!(has_custom_cups_exec_profile_overrides(&custom_opts.sandbox));

    let rendered = render_cups_exec_profile(Sandboxing::Strict, false, false, &custom_opts.sandbox)
        .expect("render profile");
    assert!(rendered.contains("mode=strict\n"));
    assert!(rendered.contains("require-landlock=true\n"));
    assert!(rendered.contains("umask=0o027\n"));
    assert!(rendered.contains("allow-read=/opt/custom-ro\n"));
    assert!(rendered.contains("allow-write=/var/tmp/custom-rw\n"));

    let pipe = spec
        .spawn_with_options(&chain, &custom_opts)
        .expect("spawn with auto-discovered cups-exec");
    let exit = pipe.wait_all().expect("wait");
    assert!(exit.is_ok());

    let logged = fs::read_to_string(&log_file).expect("read exec log");
    assert!(logged.contains("req_ll=1"), "logged={logged}");
    assert!(logged.contains("umask=0o027"), "logged={logged}");
    assert!(
        logged.contains("allow-read=/opt/custom-ro"),
        "logged={logged}"
    );
    assert!(
        logged.contains("allow-write=/var/tmp/custom-rw"),
        "logged={logged}"
    );
    // Verify temp profile files were cleaned up after wait_all/drop.
    let leftover_profiles: Vec<_> = fs::read_dir(td.path())
        .expect("read_dir")
        .filter_map(Result::ok)
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with("yindle-profile-")
        })
        .collect();
    assert!(
        leftover_profiles.is_empty(),
        "temp profiles leaked: {leftover_profiles:?}"
    );

    // CRYPTO-13 (part 3): apply_sandbox_with_ops as root with uid=None on a filter fails closed.
    let mut root_ops = MockOps {
        ids: (0, 0),
        nice_err: None,
        fail_drop: false,
        dropped: None,
        nnp: false,
        ll_status: LandlockStatus::Enforced { abi: 5 },
        ll_rules: 0,
        ll_net: None,
        seccomp_called: false,
    };
    let root_no_uid = SandboxConfig {
        mode: Sandboxing::Strict,
        uid: None,
        gid: None,
        ..SandboxConfig::default()
    };
    let err = apply_sandbox_with_ops(
        &root_no_uid,
        false,
        &LandlockContext::default(),
        &mut root_ops,
    )
    .expect_err("root filter with uid=None must fail closed");
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

    // CRYPTO-14 (part 1): backend_sandbox_mode=Some(Off) keeps filters Strict while backend is Off.
    let _ = fs::remove_file(&log_file);
    let mut split_opts = SpawnOptions::default();
    split_opts.sandbox.mode = Sandboxing::Strict;
    split_opts.backend_sandbox_mode = Some(Sandboxing::Off);
    let split_pipe = spec
        .spawn_with_options(&chain, &split_opts)
        .expect("spawn split mode");
    assert!(split_pipe.wait_all().expect("wait split").is_ok());
    let split_log = fs::read_to_string(&log_file).expect("read split log");
    // Filter ran under cups-exec `profile=strict`, backend bypassed cups-exec (`Sandboxing::Off`).
    assert!(
        split_log.contains("profile=strict "),
        "split_log={split_log}"
    );
    assert!(
        !split_log.contains("strict-backend"),
        "split_log={split_log}"
    );

    // CRYPTO-14 (part 2): per-file UPG 0775 allowance permits owned (uid, gid) 0775
    // while rejecting world-writable (0777) and foreign-group-writable binaries.
    let (cur_user, cur_group) = current_euid_egid();
    let nonroot = SecurityPolicy::for_euid(cur_user.max(1000));
    let strict_pol = SecurityPolicy::strict();
    assert!(verify_executable_metadata_with_upg(
        Path::new("/x"),
        true,
        0o775,
        1000,
        1000,
        &SecurityPolicy::for_euid(1000),
        Some((1000, 1000))
    )
    .is_ok());
    // Foreign group rejected even with UPG allowance!
    assert!(verify_executable_metadata_with_upg(
        Path::new("/x"),
        true,
        0o775,
        1000,
        2000,
        &SecurityPolicy::for_euid(1000),
        Some((1000, 1000))
    )
    .is_err());
    // World-writable rejected even with UPG allowance!
    assert!(verify_executable_metadata_with_upg(
        Path::new("/x"),
        true,
        0o777,
        1000,
        1000,
        &SecurityPolicy::for_euid(1000),
        Some((1000, 1000))
    )
    .is_err());
    // Strict policy NEVER honors UPG allowance!
    assert!(verify_executable_metadata_with_upg(
        Path::new("/x"),
        true,
        0o775,
        0,
        0,
        &strict_pol,
        Some((0, 0))
    )
    .is_err());

    let upg_bin = write_script(&filter_dir, "upg_f", "#!/bin/sh\nexit 0\n");
    fs::set_permissions(&upg_bin, fs::Permissions::from_mode(0o775)).expect("chmod 775");
    assert!(resolve_trusted_executable(
        &filter_dir,
        "upg_f",
        &SecurityPolicy::for_current_process()
    )
    .is_err());
    if cur_user != 0 {
        assert!(resolve_trusted_executable_with_upg(
            &filter_dir,
            "upg_f",
            &SecurityPolicy::for_current_process(),
            Some((cur_user, cur_group))
        )
        .is_ok());
    }
    let _ = nonroot;

    // CRYPTO-35: group/world-writable trusted_dir or ancestor rejected; open_trusted_executable pins fd.
    let bad_dir = td.path().join("writable_parent").join("filter");
    write_script(&bad_dir, "bin", "#!/bin/sh\nexit 0\n");
    fs::set_permissions(&bad_dir, fs::Permissions::from_mode(0o777)).expect("chmod 777 dir");
    assert!(
        resolve_trusted_executable(&bad_dir, "bin", &SecurityPolicy::for_current_process())
            .is_err()
    );
    assert!(
        verify_directory_chain(&bad_dir, &SecurityPolicy::for_current_process(), None).is_err()
    );
    fs::set_permissions(&bad_dir, fs::Permissions::from_mode(0o755)).expect("restore 755");
    fs::set_permissions(
        td.path().join("writable_parent"),
        fs::Permissions::from_mode(0o777),
    )
    .expect("chmod 777 ancestor");
    assert!(
        resolve_trusted_executable(&bad_dir, "bin", &SecurityPolicy::for_current_process())
            .is_err()
    );
    fs::set_permissions(
        td.path().join("writable_parent"),
        fs::Permissions::from_mode(0o755),
    )
    .expect("restore ancestor");
    let pinned = open_trusted_executable(&bad_dir, "bin", &SecurityPolicy::for_current_process())
        .expect("open pinned exec");
    assert!(pinned.is_file());
}

#[test]
fn bug_14_backchannel_fd3_and_sidechannel_fd4_wired_into_children() {
    let td = TestDir::new("bug14-fds");
    install_mock_cups_exec(td.path());
    let filter_dir = td.path().join("filter");
    let backend_dir = td.path().join("backend");
    let spool = td.path().join("spool");
    let bc_capture = td.path().join("bc_captured.txt");
    let sc_capture = td.path().join("sc_captured.txt");
    fs::write(&spool, b"HELLO").expect("write spool");

    // Filter writes data to stdout, reads backchannel from fd 3 (receiving EOF when backend closes it),
    // and checks fd 4 is open.
    write_script(
        &filter_dir,
        "f_bc",
        &format!(
            r#"#!/bin/sh
set -eu
cat "$6"
# Read from backchannel fd 3
bc_msg=$(cat <&3)
printf '%s' "$bc_msg" > "{}"
# Verify sidechannel fd 4 is open (valid fd)
if [ -e /dev/fd/4 ] || [ -e /proc/self/fd/4 ]; then
    printf 'sc-open' > "{}"
fi
"#,
            bc_capture.display(),
            sc_capture.display()
        ),
    );

    // Backend writes backchannel message on fd 3, closes fd 3 (so filter sees EOF),
    // and then drains stdin from filter.
    write_script(
        &backend_dir,
        "file",
        "#!/bin/sh\nset -eu\nprintf 'BACKEND-STATUS-OK' >&3\nexec 3>&-\ncat >/dev/null\n",
    );

    let spec = base_spec(td.path(), spool, "file", "file:///dev/null");
    let chain = vec![Conv {
        src: "text/plain".into(),
        dst: "application/vnd.cups-raw".into(),
        cost: 10,
        program: "f_bc".into(),
    }];
    let opts = SpawnOptions {
        enable_backchannel: true,
        enable_sidechannel: true,
        ..SpawnOptions::default()
    };
    let pipe = spec.spawn_with_options(&chain, &opts).expect("spawn");
    let exit = pipe.wait_all().expect("wait");
    assert!(exit.is_ok(), "exit={exit:?}");
    assert_eq!(
        fs::read_to_string(&bc_capture).expect("read bc"),
        "BACKEND-STATUS-OK"
    );
    assert_eq!(fs::read_to_string(&sc_capture).expect("read sc"), "sc-open");
}

struct FailingGroupSender {
    group_calls: usize,
    pid_calls: Vec<(u32, KillSignal)>,
}

impl SignalSender for FailingGroupSender {
    fn signal_group(&mut self, _pgid: i32, _sig: KillSignal) -> io::Result<()> {
        self.group_calls += 1;
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "group failed",
        ))
    }
    fn signal_pid(&mut self, pid: u32, sig: KillSignal) -> io::Result<()> {
        self.pid_calls.push((pid, sig));
        kill_pid(pid, sig)
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn bug_15_16_17_91_118_bounded_status_deadlock_eintr_kill_and_ppd() {
    // BUG-17: StatBuf::read_all retries EINTR without aborting.
    struct EintrReader<'a> {
        chunks: &'a [Result<&'a [u8], io::ErrorKind>],
        pos: usize,
    }
    impl io::Read for EintrReader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.pos >= self.chunks.len() {
                return Ok(0);
            }
            let item = self.chunks[self.pos];
            self.pos += 1;
            match item {
                Ok(data) => {
                    let n = data.len().min(buf.len());
                    buf[..n].copy_from_slice(&data[..n]);
                    Ok(n)
                }
                Err(kind) => Err(io::Error::new(kind, "simulated eintr")),
            }
        }
    }
    let chunks = [
        Err(io::ErrorKind::Interrupted),
        Ok(b"INFO: first\n".as_slice()),
        Err(io::ErrorKind::Interrupted),
        Ok(b"STATE: +media-low\n".as_slice()),
        Err(io::ErrorKind::Interrupted),
    ];
    let mut parsed_events = Vec::new();
    let count = StatBuf::default()
        .read_all(
            EintrReader {
                chunks: &chunks,
                pos: 0,
            },
            |ev, _| {
                parsed_events.push(ev);
            },
        )
        .expect("read_all must retry EINTR");
    assert_eq!(count, 2);
    assert_eq!(
        parsed_events[1],
        StatusEvent::State(vec![StateChange::Add("media-low".into())])
    );

    // BUG-118: parse_ppd_filters rejects unrelated prefix-colliding keywords.
    let tricky_ppd = r#"
*cupsFilterPath: "text/plain 10 evil"
*cupsFilterExtra: "text/plain 10 evil2"
*cupsFilter2Extra: "text/plain application/pdf 10 evil3"
*cupsFilter extra: "text/plain 10 evil4"
*cupsFilter: "text/plain 10 good"
*cupsFilter2 : "text/plain application/pdf 20 good2"
"#;
    let filters = parse_ppd_filters(tricky_ppd);
    assert_eq!(filters.len(), 2);
    assert_eq!(filters[0].program, "good");
    assert_eq!(filters[1].program, "good2");

    // BUG-118: apply_sandbox_with_ops rejects unclean temp_dir with InvalidInput.
    let mut ops_u = MockOps {
        ids: (1000, 1000),
        nice_err: None,
        fail_drop: false,
        dropped: None,
        nnp: false,
        ll_status: LandlockStatus::Enforced { abi: 5 },
        ll_rules: 0,
        ll_net: None,
        seccomp_called: false,
    };
    let bad_td_ctx = LandlockContext {
        temp_dir: Some(PathBuf::from("/tmp/../etc")),
        ..LandlockContext::default()
    };
    let td_err = apply_sandbox_with_ops(&SandboxConfig::default(), false, &bad_td_ctx, &mut ops_u)
        .expect_err("unclean temp_dir must fail");
    assert_eq!(td_err.kind(), io::ErrorKind::InvalidInput);

    // BUG-15: Bounded internal sync_channel drops excess DEBUG lines without OOM or deadlock.
    let td = TestDir::new("bug15-16-91");
    install_mock_cups_exec(td.path());
    let filter_dir = td.path().join("filter");
    let backend_dir = td.path().join("backend");
    let spool = td.path().join("spool");
    fs::write(&spool, b"x").expect("write");

    write_script(
        &backend_dir,
        "file",
        "#!/bin/sh\ni=0\nwhile [ \"$i\" -lt 2500 ]; do\n  echo \"DEBUG: flood $i\" >&2\n  i=$((i + 1))\ndone\nexit 0\n",
    );
    let spec = base_spec(td.path(), spool.clone(), "file", "file:///dev/null");
    let mut pipe = spec.spawn(&[]).expect("spawn flood");
    let rx = pipe.take_status_receiver().expect("rx");
    let exit = pipe.wait_all().expect("wait flood without deadlock");
    assert!(exit.is_ok());
    let received: Vec<_> = rx.try_iter().collect();
    assert!(
        received.len() <= DEFAULT_STATUS_CHANNEL_CAPACITY,
        "bounded channel exceeded cap: {}",
        received.len()
    );

    // BUG-16: FilterRun::wait_all drops piped stdout first so >64 KiB output never deadlocks.
    write_script(
        &filter_dir,
        "noisy_f",
        "#!/bin/sh\ndd if=/dev/zero bs=1024 count=128 2>/dev/null\nexit 0\n",
    );
    let noisy_chain = vec![Conv {
        src: "text/plain".into(),
        dst: "application/vnd.cups-raw".into(),
        cost: 10,
        program: "noisy_f".into(),
    }];
    let fr = spec
        .spawn_filters_only(&noisy_chain, &SpawnOptions::default(), Stdio::piped())
        .expect("spawn noisy filter");
    let _exits = fr
        .wait_all()
        .expect("wait_all must not deadlock on unread stdout");

    // BUG-16: Dropping Pipeline / FilterRun early kills and reaps sleeping children cleanly.
    write_script(&filter_dir, "sleep_f", "#!/bin/sh\nexec sleep 30\n");
    write_script(&backend_dir, "socket", "#!/bin/sh\nexec sleep 30\n");
    let sleep_spec = base_spec(
        td.path(),
        spool.clone(),
        "socket",
        "socket://127.0.0.1:9100",
    );
    let sleep_chain = vec![Conv {
        src: "text/plain".into(),
        dst: "application/vnd.cups-raw".into(),
        cost: 10,
        program: "sleep_f".into(),
    }];
    {
        let p = sleep_spec.spawn(&sleep_chain).expect("spawn drop pipe");
        let pids = p.pids();
        drop(p);
        for pid in pids {
            assert!(
                kill_pid(pid, KillSignal::Term).is_err(),
                "pid {pid} should be reaped on Drop"
            );
        }
    }

    // BUG-91: Failing signal_group falls back to per-PID SIGTERM; repeat kill_job sends 0 signals;
    // Duration::MAX does not panic.
    let mut p_kill = sleep_spec.spawn(&sleep_chain).expect("spawn kill fallback");
    let mut fg = FailingGroupSender {
        group_calls: 0,
        pid_calls: Vec::new(),
    };
    let ex1 = p_kill
        .kill_job_with_sender(Duration::MAX, &mut fg)
        .expect("kill with Duration::MAX and group fallback");
    assert_eq!(fg.group_calls, 1);
    assert_eq!(fg.pid_calls.len(), 2);
    assert!(fg.pid_calls.iter().all(|(_, s)| *s == KillSignal::Term));
    assert!(p_kill.pgid().is_none());

    // Repeat kill_job fires ZERO signals (recycled-PID protection).
    let prev_group = fg.group_calls;
    let prev_pids = fg.pid_calls.len();
    let ex2 = p_kill
        .kill_job_with_sender(Duration::from_secs(1), &mut fg)
        .expect("repeat kill returns cached exit");
    assert_eq!(ex1, ex2);
    assert_eq!(fg.group_calls, prev_group);
    assert_eq!(fg.pid_calls.len(), prev_pids);
    // Calling wait_all after kill_job returns the cached exit cleanly.
    assert_eq!(p_kill.wait_all().expect("wait after kill"), ex1);
}

#[test]
#[allow(clippy::too_many_lines)]
fn coverage_exit_status_sandbox_security_and_pipeline_paths() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::process::ExitStatusExt;
    use std::process::ExitStatus;

    struct ErrReader;
    impl io::Read for ErrReader {
        fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "broken"))
        }
    }

    // 1. exit.rs: stopped ExitStatus -> BackendExit::Failed, plus kill_job on already-exited pipeline.
    assert_eq!(
        BackendExit::from_exit_status(ExitStatus::from_raw(0x137f)),
        BackendExit::Failed
    );

    let td = TestDir::new("cov-pipeline-paths");
    install_mock_cups_exec(td.path());
    let filter_dir = td.path().join("filter");
    let backend_dir = td.path().join("backend");
    let spool = td.path().join("spool");
    fs::write(&spool, b"data").expect("write spool");

    write_script(&filter_dir, "fast_f", "#!/bin/sh\ncat \"$6\"\n");
    write_script(&backend_dir, "file", "#!/bin/sh\ncat >/dev/null\n");
    write_script(&filter_dir, "sleep_f", "#!/bin/sh\nexec sleep 30\n");
    write_script(
        &backend_dir,
        "badexec",
        "#!/nonexistent/yindle-interp-404\n",
    );

    let spec = base_spec(td.path(), spool.clone(), "file", "file:///dev/null");
    let fast_chain = vec![Conv {
        src: "text/plain".into(),
        dst: "application/vnd.cups-raw".into(),
        cost: 10,
        program: "fast_f".into(),
    }];

    // Let fast filter+backend finish before calling kill_job -> hits !any_alive & already-exited poll_children.
    let mut done_pipe = spec.spawn(&fast_chain).expect("spawn fast");
    assert_eq!(done_pipe.dropped_status_count(), 0);
    std::thread::sleep(Duration::from_millis(80));
    let done_exit = done_pipe
        .kill_job(Duration::from_millis(50))
        .expect("kill already exited");
    assert!(done_exit.is_ok());

    // 2. status.rs: non-EINTR error in StatBuf::read_all, disconnected bounded reader (debug & high-prio),
    //    and full bounded channel shedding high-prio STATE and non-debug INFO events.
    assert!(StatBuf::default().read_all(ErrReader, |_, _| {}).is_err());

    let (tx_disc1, rx_disc1) = mpsc::sync_channel(1);
    drop(rx_disc1);
    let dropped1 = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    let h1 = spawn_stderr_reader_bounded(
        io::Cursor::new(b"DEBUG: one\nDEBUG: two\n".to_vec()),
        "f".into(),
        false,
        tx_disc1,
        std::sync::Arc::clone(&dropped1),
    );
    h1.join().unwrap();

    let (tx_disc2, rx_disc2) = mpsc::sync_channel(1);
    drop(rx_disc2);
    let dropped2 = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    let h2 = spawn_stderr_reader_bounded(
        io::Cursor::new(b"STATE: +busy\nINFO: next\n".to_vec()),
        "b".into(),
        true,
        tx_disc2,
        std::sync::Arc::clone(&dropped2),
    );
    h2.join().unwrap();

    let (tx_full, _rx_full) = mpsc::sync_channel(1);
    tx_full
        .try_send(StatusMessage {
            stage: "seed".into(),
            is_backend: false,
            event: StatusEvent::Log {
                severity: LogSeverity::Info,
                message: "full".into(),
            },
            raw: "INFO: full".into(),
        })
        .unwrap();
    let dropped3 = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    let h3 = spawn_stderr_reader_bounded(
        io::Cursor::new(b"STATE: +toner-low\nINFO: dropped\n".to_vec()),
        "b".into(),
        true,
        tx_full,
        std::sync::Arc::clone(&dropped3),
    );
    h3.join().unwrap();
    assert_eq!(dropped3.load(std::sync::atomic::Ordering::Relaxed), 2);

    // 3. sandbox.rs: device path edge cases, from_cups_config uid/gid branches, render_cups_exec_profile errors.
    assert!(!is_allowed_backend_device_path(Path::new("dev/lp0")));
    assert!(!is_allowed_backend_device_path(Path::new(
        "/dev/../dev/lp0"
    )));
    assert!(!is_allowed_backend_device_path(Path::new(
        OsStr::from_bytes(b"/dev/lp\xff")
    )));
    assert!(is_allowed_backend_device_path(Path::new("/dev/usblp0")));
    assert!(is_allowed_backend_device_path(Path::new("/dev/parport/0")));
    assert_eq!(
        resolve_backend_device_paths("serial:/dev/ttyS0\n"),
        Vec::<PathBuf>::new()
    );
    assert_eq!(
        resolve_backend_device_paths("no-colon"),
        Vec::<PathBuf>::new()
    );
    assert_eq!(
        resolve_backend_device_paths("serial:/dev/ttyACM0"),
        vec![PathBuf::from("/dev/ttyACM0")]
    );
    assert_eq!(
        resolve_backend_device_paths("serial:/dev/ttyAMA0"),
        vec![PathBuf::from("/dev/ttyAMA0")]
    );
    assert_eq!(
        resolve_backend_device_paths("usb:/dev/usblp0"),
        vec![PathBuf::from("/dev/usblp0")]
    );
    assert_eq!(
        resolve_backend_device_paths("parallel:///dev/parport/0"),
        vec![PathBuf::from("/dev/parport/0")]
    );
    assert_eq!(
        resolve_backend_device_paths("usb:relative"),
        Vec::<PathBuf>::new()
    );

    let (cur_u, _) = current_euid_egid();
    let mut cfg = Config {
        cupsd: CupsdConfig::defaults(),
        files: CupsFilesConfig::defaults(),
    };
    cfg.files.user = 0;
    cfg.files.group = 0;
    assert_eq!(SandboxConfig::from_cups_config(&cfg).gid, None);
    if cur_u != 0 {
        cfg.files.user = cur_u;
        cfg.files.group = 0;
        assert!(SandboxConfig::from_cups_config(&cfg).gid.is_some());
    }

    let no_rl_cfg = SandboxConfig {
        rlimits: None,
        ..SandboxConfig::default()
    };
    let no_rl_prof =
        render_cups_exec_profile(Sandboxing::Strict, false, false, &no_rl_cfg).unwrap();
    assert!(!no_rl_prof.contains("rlimit-"));

    let mut bad_ro = SandboxConfig::default();
    bad_ro.extra_read_paths.push(PathBuf::from("relative/path"));
    assert!(render_cups_exec_profile(Sandboxing::Strict, false, false, &bad_ro).is_err());
    let mut bad_ro_utf8 = SandboxConfig::default();
    bad_ro_utf8
        .extra_read_paths
        .push(PathBuf::from(OsStr::from_bytes(b"/opt/\xff")));
    assert!(render_cups_exec_profile(Sandboxing::Strict, false, false, &bad_ro_utf8).is_err());

    let mut unclean_write_cfg = SandboxConfig::default();
    unclean_write_cfg
        .extra_write_paths
        .push(PathBuf::from("/tmp/../etc"));
    assert!(
        render_cups_exec_profile(Sandboxing::Strict, false, false, &unclean_write_cfg).is_err()
    );
    let mut non_utf8_write_cfg = SandboxConfig::default();
    non_utf8_write_cfg
        .extra_write_paths
        .push(PathBuf::from(OsStr::from_bytes(b"/var/tmp/\xff")));
    assert!(
        render_cups_exec_profile(Sandboxing::Strict, false, false, &non_utf8_write_cfg).is_err()
    );

    // 4. security.rs: Default, exec_verified_executable error path, verify_executable_path(_with_upg),
    //    reject_symlinks=false, verify_directory_chain errors, strict UPG ignored on /bin/sh, prefix denylist.
    let def_pol = SecurityPolicy::default();
    let canon_fdir = fs::canonicalize(&filter_dir).unwrap();
    let fast_bin = filter_dir.join("fast_f");
    assert!(verify_executable_path(&fast_bin, std::slice::from_ref(&canon_fdir), &def_pol).is_ok());
    assert!(verify_executable_path_with_upg(
        &fast_bin,
        std::slice::from_ref(&canon_fdir),
        &def_pol,
        None
    )
    .is_ok());
    let mut allow_sym = def_pol.clone();
    allow_sym.reject_symlinks = false;
    assert!(
        verify_executable_path(&fast_bin, std::slice::from_ref(&canon_fdir), &allow_sym).is_ok()
    );

    let pinned_fast = open_trusted_executable(&filter_dir, "fast_f", &def_pol).unwrap();
    assert!(exec_verified_executable(&pinned_fast, "bad\0argv0", &[], &HashMap::new()).is_err());

    assert!(verify_directory_chain(&fast_bin, &def_pol, None).is_err());
    if cur_u != 0 {
        assert!(verify_directory_chain(&filter_dir, &SecurityPolicy::strict(), None).is_err());
    }
    let mut foreign_pol = def_pol.clone();
    foreign_pol.allowed_uids = vec![999_998];
    assert!(verify_directory_chain(&filter_dir, &foreign_pol, None).is_err());
    if Path::new("/bin/sh").is_file() {
        let roots = vec![PathBuf::from("/bin"), PathBuf::from("/usr/bin")];
        let _ = verify_executable_path_with_upg(
            Path::new("/bin/sh"),
            &roots,
            &SecurityPolicy::strict(),
            Some((0, 0)),
        );
    }
    assert!(is_prohibited_pipeline_env("YINDLE_MTLS_CUSTOM"));
    assert!(is_prohibited_pipeline_env("PRESSWORK_MTLS_CUSTOM"));
    assert!(is_prohibited_pipeline_env("YINDLE_REQUIRE_CUSTOM"));

    // 5. lib.rs: resolve_active_filters, status_sync_tx, FilterRun drop while live + dropped_status_count,
    //    Relaxed without cups-exec, bad cups_exec_path, bad shebang backend spawn failure (PartialSpawnGuard),
    //    unclean extra_read_paths build_stage_command failure, missing backend/filter errors.
    assert_eq!(
        spec.resolve_active_filters(&fast_chain, &def_pol)
            .unwrap()
            .len(),
        1
    );
    let bad_chain = vec![Conv {
        src: "text/plain".into(),
        dst: "application/vnd.cups-raw".into(),
        cost: 10,
        program: "missing_filter".into(),
    }];
    assert!(spec.resolve_active_filters(&bad_chain, &def_pol).is_err());
    assert!(spec.spawn(&bad_chain).is_err());
    assert!(spec
        .spawn_filters_only(&bad_chain, &SpawnOptions::default(), Stdio::null())
        .is_err());

    let missing_backend_spec = base_spec(td.path(), spool.clone(), "missing", "missing://host");
    assert!(missing_backend_spec.spawn(&[]).is_err());

    let (sync_tx, sync_rx) = mpsc::sync_channel(64);
    let sync_opts = SpawnOptions {
        status_sync_tx: Some(sync_tx),
        ..SpawnOptions::default()
    };
    let sp = spec
        .spawn_with_options(&fast_chain, &sync_opts)
        .expect("spawn with status_sync_tx");
    assert!(sp.wait_all().unwrap().is_ok());
    drop(sync_rx);

    // FilterRun: dropped_status_count and dropping a live sleeping FilterRun early.
    let sleep_chain = vec![Conv {
        src: "text/plain".into(),
        dst: "application/vnd.cups-raw".into(),
        cost: 10,
        program: "sleep_f".into(),
    }];
    {
        let fr = spec
            .spawn_filters_only(&sleep_chain, &SpawnOptions::default(), Stdio::null())
            .expect("spawn live FilterRun");
        assert_eq!(fr.dropped_status_count(), 0);
        drop(fr);
    }

    // Bad shebang backend fails bc.spawn() -> exercises error formatting + PartialSpawnGuard cleanup.
    let badexec_spec = base_spec(td.path(), spool.clone(), "badexec", "badexec://host");
    let mut off_opts = SpawnOptions::default();
    off_opts.sandbox.mode = Sandboxing::Off;
    assert!(badexec_spec
        .spawn_with_options(&sleep_chain, &off_opts)
        .is_err());

    // Unclean extra_read_paths triggers build_stage_command Err on filter and backend stages.
    let mut bad_prof_opts = SpawnOptions::default();
    bad_prof_opts
        .sandbox
        .extra_read_paths
        .push(PathBuf::from("rel/bad"));
    assert!(spec
        .spawn_with_options(&fast_chain, &bad_prof_opts)
        .is_err());
    assert!(spec.spawn_with_options(&[], &bad_prof_opts).is_err());

    // Bad explicit cups_exec_path fails resolve_cups_exec_for_mode.
    let mut bad_exec_opts = SpawnOptions::default();
    bad_exec_opts.sandbox.cups_exec_path = Some(td.path().join("daemon/nonexistent-exec"));
    assert!(spec.spawn_with_options(&[], &bad_exec_opts).is_err());

    // Sandboxing::Relaxed without cups-exec returns Ok(None) and spawns cleanly.
    let td_no_exec = TestDir::new("cov-relaxed-no-exec");
    let bdir2 = td_no_exec.path().join("backend");
    let spool2 = td_no_exec.path().join("spool");
    fs::write(&spool2, b"ok").unwrap();
    write_script(&bdir2, "file", "#!/bin/sh\ncat >/dev/null\n");
    let spec2 = base_spec(td_no_exec.path(), spool2, "file", "file:///dev/null");
    let mut relaxed_opts = SpawnOptions::default();
    relaxed_opts.sandbox.mode = Sandboxing::Relaxed;
    let rp = spec2.spawn_with_options(&[], &relaxed_opts).unwrap();
    assert!(rp.wait_all().unwrap().is_ok());

    // 6. Exercise OsSandboxOps thread-scoped methods on a dedicated disposable thread
    //    so PR_SET_NO_NEW_PRIVS / Landlock / seccomp never affect the test runner thread.
    std::thread::spawn(|| {
        let mut ops = OsSandboxOps;
        let _ = ops.set_no_new_privs();
        let _ = ops.apply_landlock_with_net(&[], NetworkPolicy::AllowAll);
        let _ = ops.apply_network_seccomp();
    })
    .join()
    .expect("disposable sandbox thread");
}
