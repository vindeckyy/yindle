use std::process::Command;

#[test]
fn ipp_cli_discovery_and_bad_uri() {
    let bin = env!("CARGO_BIN_EXE_ipp");
    let out = Command::new(bin).output().unwrap();
    assert!(out.status.success());
    let txt = String::from_utf8_lossy(&out.stdout);
    assert!(txt.contains("network ipp "));
    assert!(txt.contains("network ipps "));
    assert!(txt.contains("network http "));
    assert!(txt.contains("network https "));

    let fail = Command::new(bin)
        .args(["1", "u", "t", "1", ""])
        .env("DEVICE_URI", "ftp://invalid/queue")
        .env("AUTH_USERNAME", "alice")
        .env("AUTH_PASSWORD", "secret")
        .output()
        .unwrap();
    assert_eq!(fail.status.code(), Some(1));

    // L-8: cleartext Basic credentials over ipp:// are refused by default before connecting.
    let cleartext_refused = Command::new(bin)
        .args(["1", "u", "t", "1", ""])
        .env("DEVICE_URI", "ipp://alice:s3cr3t@127.0.0.1:631/ipp/print")
        .env_remove("CUPS_IPP_ALLOW_CLEARTEXT_AUTH")
        .output()
        .unwrap();
    assert_eq!(cleartext_refused.status.code(), Some(1));
    let clear_err = String::from_utf8_lossy(&cleartext_refused.stderr);
    assert!(clear_err.contains("refusing to send Basic credentials over cleartext"));
    assert!(!clear_err.contains("s3cr3t"));

    // L-13: malformed userinfo & query-string secrets are redacted in bad-URI logs.
    let bad_uri_secret = Command::new(bin)
        .args(["1", "u", "t", "1", ""])
        .env("DEVICE_URI", "ftp://alice:pa/ss@host/p?token=tok_secret")
        .output()
        .unwrap();
    assert_eq!(bad_uri_secret.status.code(), Some(1));
    let bad_err = String::from_utf8_lossy(&bad_uri_secret.stderr);
    assert!(!bad_err.contains("pa/ss"));
    assert!(!bad_err.contains("tok_secret"));
    assert!(bad_err.contains("ftp://***@host/p?token=***"));

    // BUG-97: invalid argc (`--help`, argc == 2) must exit FAILED (1), not run discovery (0).
    let invalid_argc = Command::new(bin).arg("--help").output().unwrap();
    assert_eq!(invalid_argc.status.code(), Some(1));
    assert_eq!(invalid_argc.stdout, [] as [u8; 0]);
}
