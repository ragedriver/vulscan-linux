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
fn start_prints_every_package_and_the_advisory() {
    let output = cli().arg("start").output().unwrap();
    assert!(output.status.success(), "{output:?}");
    let report = String::from_utf8(output.stdout).unwrap();
    assert!(report.contains("extra-git"));
    assert!(report.contains("1:2.0-1"));
    assert!(report.contains("pam"));
    assert!(report.contains("1.7.0-2"));
    assert!(report.contains("[Arch affected] High | arbitrary filesystem access"));
    assert!(report.contains("CVE-2025-6020"));
    assert!(report.contains("no fix recorded"));
    assert!(report.contains("4 packages scanned"));
    assert!(report.contains("CVE-2026-125700"));
    assert!(report.contains("CVE-2020-23922"));
    assert!(report.contains("Upstream match"));
    assert!(output.stderr.is_empty());
    assert!(!report.contains('\x1b'));
}

#[test]
fn command_failures_never_look_like_a_clean_scan() {
    for program in ["pacman", "curl"] {
        let output = cli().env("FAIL", program).arg("start").output().unwrap();
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        assert!(String::from_utf8_lossy(&output.stderr).contains(program));
        assert!(!output.stderr.contains(&0x1b));
    }
}

#[test]
fn usage_and_help() {
    for args in [
        vec![],
        vec!["scan"],
        vec!["start", "extra"],
        vec!["start", "--vulnerable-only", "extra"],
    ] {
        let output = cli().args(args).output().unwrap();
        assert_eq!(output.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&output.stderr).contains("vulscan start"));
    }
    let help = cli().arg("--help").output().unwrap();
    assert!(help.status.success());
    assert!(String::from_utf8_lossy(&help.stdout).contains("vulscan start"));
}

#[test]
fn filtered_scan_hides_inconclusive_and_preserves_coverage() {
    let output = cli().args(["start", "--vulnerable-only"]).output().unwrap();
    assert!(output.status.success());
    let report = String::from_utf8(output.stdout).unwrap();
    assert!(report.contains("CVE-2026-125700"));
    assert!(report.contains("CVE-2025-6020"));
    assert!(!report.contains("CVE-2020-23922"));
    assert!(!report.contains("extra-git"));
    assert!(report.contains("4 packages scanned"));
    assert!(report.contains("combined 3/4 (75.0%)"));
}

#[test]
fn failed_curl_feed_warns_without_erasing_other_results() {
    for fail in ["upstream", "malformed"] {
        let output = cli().env("FAIL", fail).arg("start").output().unwrap();
        assert!(output.status.success());
        let report = String::from_utf8(output.stdout).unwrap();
        assert!(String::from_utf8_lossy(&output.stderr).contains("reduced coverage"));
        assert!(report.contains("CVE-2025-6020"));
        assert!(!report.contains("CVE-2026-125700"));
        assert!(report.contains("Reduced coverage"));
    }
}

#[test]
fn fixes_filter_stale_issues_even_when_the_live_supplement_fails() {
    let output = cli()
        .env("CURRENT", "yes")
        .env("FAIL", "upstream")
        .args(["start", "--vulnerable-only"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let report = String::from_utf8(output.stdout).unwrap();
    assert!(!report.contains("CVE-2025-6020"));
    assert!(report.contains("No actionable version matches"));
    assert!(report.contains("1 inconclusive match ruled out"));
}

#[test]
fn kernel_packages_get_one_grouped_entry_each() {
    for args in [&["start"][..], &["start", "--vulnerable-only"]] {
        let output = cli().env("KERNEL", "yes").args(args).output().unwrap();
        assert!(output.status.success(), "{output:?}");
        assert!(output.stderr.is_empty());
        let report = String::from_utf8(output.stdout).unwrap();
        assert!(!report.contains('\x1b'));
        assert_eq!(report.matches("[Kernel match]").count(), 2);
        let cleared = |line: &&str| {
            line.contains("First release clear of all listed CVEs: ")
                || line.contains("No release clears every listed CVE. ")
        };
        assert_eq!(report.lines().filter(cleared).count(), 2);
        assert!(report.contains("Bundled kernel CVE snapshot: "));
        assert!(report.contains("6 packages scanned"));
        // Thousands of CVEs match, but the report stays short.
        assert!(report.matches("CVE-").count() < 60);
        assert!(report.contains(" more\n"));
    }
    let output = cli().arg("start").output().unwrap();
    assert!(!String::from_utf8(output.stdout).unwrap().contains("kernel"));
}

#[test]
fn a_kernel_newer_than_the_bundled_data_is_never_silent() {
    for args in [&["start"][..], &["start", "--vulnerable-only"]] {
        let output = cli().env("KERNEL", "newer").args(args).output().unwrap();
        assert!(output.status.success(), "{output:?}");
        let report = String::from_utf8(output.stdout).unwrap();
        for package in ["linux 999.0.1.arch1-1", "linux-lts 999.0-1"] {
            assert!(report.contains(&format!("Kernel check incomplete: {package} is newer")));
        }
    }
}
