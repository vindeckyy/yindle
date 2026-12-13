use std::io::Write;
use std::process::{Command, Stdio};

#[test]
fn cups_lpd_cli_valid_and_invalid_ipp_port() {
    let bin = env!("CARGO_BIN_EXE_cups-lpd");

    // Invalid IPP_PORT (header injection attempt) must fail closed.
    let bad = Command::new(bin)
        .env("IPP_PORT", "631\r\nX-Injected: 1")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(!bad.status.success());

    // Valid 0x01 print-waiting command exits 0 and writes 0x00 ACK.
    let mut child = Command::new(bin)
        .env("IPP_PORT", "631")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(b"\x01lp\n").unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    assert_eq!(out.stdout, vec![0]);

    // BUG-102: Remote 0x05 cancel is disabled by default -> NACK (0x01).
    let mut rm_child = Command::new(bin)
        .env("IPP_PORT", "631")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    rm_child
        .stdin
        .take()
        .unwrap()
        .write_all(b"\x05lp victim 1\n")
        .unwrap();
    let rm_out = rm_child.wait_with_output().unwrap();
    assert!(rm_out.status.success());
    assert_eq!(rm_out.stdout, vec![1]);

    // Explicit `CUPS_LPD_SPOOL_DIR`, `CUPS_REQUESTROOT/tmp`, and `CUPS_LPD_ALLOW_REMOVE_JOBS=1`.
    let dir = std::env::temp_dir().join(format!("pw-lpd-cli-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let req_tmp = dir.join("tmp");
    std::fs::create_dir_all(&req_tmp).unwrap();

    let mut sp_child = Command::new(bin)
        .env("IPP_PORT", "631")
        .env("CUPS_LPD_SPOOL_DIR", &dir)
        .env("CUPS_LPD_ALLOW_REMOVE_JOBS", "yes")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    sp_child
        .stdin
        .take()
        .unwrap()
        .write_all(b"\x01lp\n")
        .unwrap();
    let sp_out = sp_child.wait_with_output().unwrap();
    assert!(sp_out.status.success());
    assert_eq!(sp_out.stdout, vec![0]);

    let mut reqroot_child = Command::new(bin)
        .env("IPP_PORT", "631")
        .env_remove("CUPS_LPD_SPOOL_DIR")
        .env("CUPS_REQUESTROOT", &dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    reqroot_child
        .stdin
        .take()
        .unwrap()
        .write_all(b"\x01lp\n")
        .unwrap();
    let reqroot_out = reqroot_child.wait_with_output().unwrap();
    assert!(reqroot_out.status.success());
    assert_eq!(reqroot_out.stdout, vec![0]);

    let _ = std::fs::remove_dir_all(&dir);
}
