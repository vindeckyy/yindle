use std::os::unix::fs::PermissionsExt;
use std::process::Command;

#[test]
fn cups_deviced_cli_usage_empty_dir_and_unsafe_dir_reject() {
    let bin = env!("CARGO_BIN_EXE_cups-deviced");

    let bad = Command::new(bin).output().unwrap();
    assert_eq!(bad.status.code(), Some(1));

    let dir = std::env::temp_dir().join(format!("pw-deviced-cli-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();

    let ok = Command::new(bin)
        .args(["1", "0", "1", &dir.to_string_lossy()])
        .output()
        .unwrap();
    assert!(ok.status.success());

    // CRYPTO-16: Group-writable backend directory is refused even with a valid script inside.
    let probe = dir.join("01-probe");
    std::fs::write(
        &probe,
        "#!/bin/sh\necho 'network ipp://10.0.0.9/ipp \"T\" \"T\"'\n",
    )
    .unwrap();
    std::fs::set_permissions(&probe, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o775)).unwrap();
    let gw = Command::new(bin)
        .args(["1", "0", "1", &dir.to_string_lossy()])
        .output()
        .unwrap();
    assert!(gw.status.success());
    assert!(
        gw.stdout.is_empty(),
        "group-writable dir must not execute backends"
    );

    // Fix perms to 0755 -> backend executes cleanly.
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    let run = Command::new(bin)
        .args(["1", "0", "2", &dir.to_string_lossy()])
        .output()
        .unwrap();
    assert!(run.status.success());
    assert!(String::from_utf8_lossy(&run.stdout).contains("ipp://10.0.0.9/ipp"));

    let _ = std::fs::remove_dir_all(&dir);
}
