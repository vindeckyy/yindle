use std::io::Write;
use std::process::{Command, Stdio};

#[test]
fn file_cli_discovery_and_policy_block() {
    let bin = env!("CARGO_BIN_EXE_file");
    let out = Command::new(bin).output().unwrap();
    assert!(out.status.success());

    let fail = Command::new(bin)
        .args(["1", "u", "t", "1", ""])
        .env("DEVICE_URI", "file:///tmp/blocked.out")
        .env_remove("CUPS_FILE_DEVICE")
        .env_remove("CUPS_SERVERROOT")
        .output()
        .unwrap();
    assert_eq!(fail.status.code(), Some(1));

    // 5-arg stdin mode writes piped stdin to an allowed target file.
    let dir = std::fs::canonicalize(std::env::temp_dir())
        .unwrap()
        .join(format!("pw-file-cli-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let dst = dir.join("stdin.out");

    let mut child = Command::new(bin)
        .args(["1", "u", "t", "1", ""])
        .env("DEVICE_URI", format!("file://{}", dst.display()))
        .env("CUPS_FILE_DEVICE", "yes")
        .env("CUPS_FILE_DEVICE_PATTERN", format!("^{}/", dir.display()))
        .env("CUPS_SERVERROOT", dir.to_str().unwrap())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"file-stdin-bytes")
        .unwrap();
    let ok = child.wait_with_output().unwrap();
    assert!(ok.status.success());
    assert_eq!(std::fs::read(&dst).unwrap(), b"file-stdin-bytes");
    let _ = std::fs::remove_dir_all(&dir);
}
