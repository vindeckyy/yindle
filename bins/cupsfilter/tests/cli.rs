use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

static SEQ: AtomicU64 = AtomicU64::new(0);

#[test]
fn cupsfilter_cli_end_to_end() {
    let bin = env!("CARGO_BIN_EXE_cupsfilter");

    let help = Command::new(bin).arg("--help").output().expect("help");
    assert!(help.status.success());
    assert!(String::from_utf8_lossy(&help.stdout).contains("Usage: cupsfilter"));

    let id = SEQ.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!("pw-cfilter-cli-{}-{id}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(root.join("share/mime")).expect("mkdir mime");
    fs::create_dir_all(root.join("lib/filter")).expect("mkdir filter");
    fs::create_dir_all(root.join("etc")).expect("mkdir etc");
    fs::create_dir_all(root.join("tmp")).expect("mkdir tmp");

    fs::write(
        root.join("share/mime/mime.types"),
        "text/plain txt printable(0,1024)\napplication/pdf pdf string(0,%PDF)\n",
    )
    .expect("write types");
    fs::write(
        root.join("share/mime/mime.convs"),
        "text/plain application/pdf 10 txt2pdf\n",
    )
    .expect("write convs");

    let filt = root.join("lib/filter/txt2pdf");
    fs::write(
        &filt,
        "#!/bin/sh\nprintf '%%PDF-1.4:%s' \"$(cat \"$6\")\"\n",
    )
    .expect("write filt");
    fs::set_permissions(&filt, fs::Permissions::from_mode(0o755)).expect("chmod");

    // 1. `--list-filters`
    let list = Command::new(bin)
        .args([
            "--list-filters",
            "-i",
            "text/plain",
            "-m",
            "application/pdf",
        ])
        .env("CUPS_DATADIR", root.join("share"))
        .env("CUPS_SERVERROOT", root.join("etc"))
        .env("CUPS_SERVERBIN", root.join("lib"))
        .output()
        .expect("list");
    assert!(list.status.success());
    assert_eq!(String::from_utf8_lossy(&list.stdout), "txt2pdf\n");

    // CRYPTO-13: Non-root `Sandboxing::Strict` fails closed when `cups-exec` is absent.
    // Pass `Sandboxing relaxed` in `etc/cups-files.conf` for this non-root CLI test,
    // and explicitly verify strict mode fails closed without `cups-exec`.
    let strict_root = root.join("strict-etc");
    fs::create_dir_all(&strict_root).expect("mkdir strict-etc");
    fs::write(strict_root.join("cups-files.conf"), "Sandboxing strict\n").expect("write strict");
    let mut strict_child = Command::new(bin)
        .args(["-m", "application/pdf"])
        .env("CUPS_DATADIR", root.join("share"))
        .env("CUPS_SERVERROOT", &strict_root)
        .env("CUPS_SERVERBIN", root.join("lib"))
        .env("TMPDIR", root.join("tmp"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn strict");
    strict_child
        .stdin
        .take()
        .expect("stdin")
        .write_all(b"HELLO")
        .expect("write stdin");
    let strict_out = strict_child.wait_with_output().expect("wait strict");
    assert!(
        !strict_out.status.success(),
        "Sandboxing strict without cups-exec must fail closed"
    );

    fs::write(root.join("etc/cups-files.conf"), "Sandboxing relaxed\n")
        .expect("write cups-files.conf");

    // 2. Stdin -> filter -> stdout
    let mut child = Command::new(bin)
        .args(["-m", "application/pdf"])
        .env("CUPS_DATADIR", root.join("share"))
        .env("CUPS_SERVERROOT", root.join("etc"))
        .env("CUPS_SERVERBIN", root.join("lib"))
        .env("TMPDIR", root.join("tmp"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(b"HELLO")
        .expect("write stdin");
    let out = child.wait_with_output().expect("wait");
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&out.stdout), "%PDF-1.4:HELLO");

    // 3. BUG-105: `- file.txt` rejected on CLI.
    let dup = Command::new(bin)
        .args(["-", "extra.txt"])
        .output()
        .expect("run dup");
    assert_eq!(dup.status.code(), Some(1));

    let _ = fs::remove_dir_all(&root);
}
