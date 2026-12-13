use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::{Command, Stdio};
use std::thread;

#[test]
fn socket_cli_discovery_and_bad_uri() {
    let bin = env!("CARGO_BIN_EXE_socket");
    let out = Command::new(bin).output().unwrap();
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("network socket "));

    let fail = Command::new(bin)
        .args(["1", "u", "t", "1", ""])
        .env("DEVICE_URI", "bad://uri")
        .output()
        .unwrap();
    assert_eq!(fail.status.code(), Some(1));

    // 5-arg stdin streaming mode against a local JetDirect listener.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv = thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        let mut got = Vec::new();
        s.read_to_end(&mut got).unwrap();
        got
    });
    let mut child = Command::new(bin)
        .args(["1", "u", "t", "1", ""])
        .env(
            "DEVICE_URI",
            format!("socket://127.0.0.1:{port}?waiteof=false"),
        )
        .env("CUPS_ALLOW_LOOPBACK_BACKENDS", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"stdin-jetdirect-payload")
        .unwrap();
    let res = child.wait_with_output().unwrap();
    assert!(res.status.success());
    assert_eq!(srv.join().unwrap(), b"stdin-jetdirect-payload");
}
