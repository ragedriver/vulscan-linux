#![cfg(unix)]

use std::process::Command;

fn cli() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_vulscan"));
    // Restrict PATH to the local stubs. Tests never inspect the host or use the network.
    command
        .env_clear()
        .env("PATH", concat!(env!("CARGO_MANIFEST_DIR"), "/tests/bin"));
    command
}

#[test]
fn usage_and_help() {
    for args in [
        vec![],
        vec!["scan"],
        vec!["start", "extra"],
        vec!["start", "--vulnerable-only", "extra"],
        vec!["start", "--vulnerable-only", "--vulnerable-only"],
        vec!["start", "--exploited-only", "--exploited-only"],
        vec!["start", "--exploited-only", "--unknown"],
        vec![
            "start",
            "--vulnerable-only",
            "--exploited-only",
            "--exploited-only",
        ],
    ] {
        let output = cli().args(args).output().unwrap();
        assert_eq!(output.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&output.stderr).contains("vulscan start"));
    }
    let help = cli().arg("--help").output().unwrap();
    assert!(help.status.success());
    let text = String::from_utf8(help.stdout).unwrap();
    assert!(text.contains("vulscan start"));
    assert!(text.contains("--exploited-only"));
    assert!(text.contains("Supported distributions: Arch Linux, CachyOS"));
}
