use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};

#[derive(Debug)]
struct Output {
    status: ExitCode,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

fn stub(program: &str) -> Command {
    let mut command = Command::new(program);
    command
        .env_clear()
        .env("PATH", concat!(env!("CARGO_MANIFEST_DIR"), "/tests/bin"));
    command
}

fn start(view: View, env: &[(&str, &str)]) -> Output {
    let host = Host {
        root: Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/arch")),
        command: &|program| {
            let mut command = stub(program);
            command.envs(env.iter().copied());
            command
        },
    };
    let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
    let status = host.start(view, false, &mut stdout, &mut stderr);
    Output {
        status,
        stdout,
        stderr,
    }
}

#[test]
fn unsupported_or_invalid_distribution_stops_before_inventory_and_downloads() {
    for (root, message) in [
        (
            "unsupported",
            "unsupported distribution 'manjaro' (supported: Arch Linux, CachyOS)",
        ),
        ("etc-invalid", "invalid ID in os-release"),
        ("no-release", "could not open os-release"),
    ] {
        let host = Host {
            root: &Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures")
                .join(root),
            command: &|program| panic!("unexpected command: {program}"),
        };
        let (mut out, mut err) = (Vec::new(), Vec::new());
        assert_eq!(
            host.start(View::All, false, &mut out, &mut err),
            ExitCode::FAILURE
        );
        assert!(out.is_empty());
        assert!(String::from_utf8(err).unwrap().contains(message));
    }
}

#[test]
fn disabled_sources_are_never_requested_or_reported_as_failed() {
    for curl in [true, false] {
        let profile = distro::Profile {
            name: "Example Linux",
            id: "example",
            tracker: None,
            curl,
            kev: false,
            kernels: &[],
            ..distro::ARCH
        };
        let downloads = AtomicUsize::new(0);
        let host = Host {
            root: Path::new("/"),
            command: &|program| {
                if program == "curl" {
                    downloads.fetch_add(1, Ordering::Relaxed);
                }
                let mut cmd = stub(program);
                cmd.env("KERNEL", "yes");
                cmd
            },
        };
        let (mut out, mut err) = (Vec::new(), Vec::new());
        host.scan(&profile, View::All, false, &mut out, &mut err)
            .unwrap();
        assert_eq!(downloads.load(Ordering::Relaxed), usize::from(curl));
        assert!(err.is_empty());
        let report = String::from_utf8(out).unwrap();
        assert!(report.starts_with("Vulscan | Example Linux | pacman"));
        assert!(!report.contains("Arch"));
        assert!(!report.contains("KEV"));
        assert!(!report.contains("security.archlinux.org"));
        assert!(!report.contains("cross-checks"));
        assert!(!report.contains("Reduced coverage"));
        assert!(!report.contains("kernel CVE snapshot"));
        assert_eq!(report.contains("CVE-2026-125700"), curl);
        assert_eq!(report.contains("Live upstream advisories: curl"), curl);
    }
}

#[test]
fn start_prints_every_package_and_the_advisory() {
    let output = start(View::All, &[]);
    assert_eq!(output.status, ExitCode::SUCCESS, "{output:?}");
    let report = String::from_utf8(output.stdout).unwrap();
    assert!(report.starts_with("Vulscan | Arch Linux | pacman\n"));
    assert!(report.contains("Distribution advisories: Arch Security Tracker"));
    assert!(report.contains("Live upstream advisories: curl"));
    assert!(report.contains("https://security.archlinux.org/AVG-2901"));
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
        let output = start(View::All, &[("FAIL", program)]);
        assert_eq!(output.status, ExitCode::FAILURE);
        assert!(output.stdout.is_empty());
        assert!(String::from_utf8_lossy(&output.stderr).contains(program));
        assert!(!output.stderr.contains(&0x1b));
    }
}

#[test]
fn filtered_scan_hides_inconclusive_and_preserves_coverage() {
    let output = start(View::Vulnerable, &[]);
    assert_eq!(output.status, ExitCode::SUCCESS);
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
        let output = start(View::All, &[("FAIL", fail)]);
        assert_eq!(output.status, ExitCode::SUCCESS);
        let report = String::from_utf8(output.stdout).unwrap();
        assert!(String::from_utf8_lossy(&output.stderr).contains("reduced coverage"));
        assert!(report.contains("CVE-2025-6020"));
        assert!(!report.contains("CVE-2026-125700"));
        assert!(report.contains("Reduced coverage"));
    }
}

#[test]
fn fixes_filter_stale_issues_even_when_the_live_supplement_fails() {
    let output = start(
        View::Vulnerable,
        &[("CURRENT", "yes"), ("FAIL", "upstream")],
    );
    assert_eq!(output.status, ExitCode::SUCCESS);
    let report = String::from_utf8(output.stdout).unwrap();
    assert!(!report.contains("CVE-2025-6020"));
    assert!(report.contains("No actionable version matches"));
    assert!(report.contains("1 inconclusive match ruled out"));
}

#[test]
fn kernel_packages_get_one_grouped_entry_each() {
    for only in [false, true] {
        let output = start(
            if only { View::Vulnerable } else { View::All },
            &[("KERNEL", "yes")],
        );
        assert_eq!(output.status, ExitCode::SUCCESS, "{output:?}");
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
    let output = start(View::All, &[]);
    assert!(!String::from_utf8(output.stdout).unwrap().contains("kernel"));
}

#[test]
fn a_kernel_newer_than_the_bundled_data_is_never_silent() {
    for only in [false, true] {
        let output = start(
            if only { View::Vulnerable } else { View::All },
            &[("KERNEL", "newer")],
        );
        assert_eq!(output.status, ExitCode::SUCCESS, "{output:?}");
        let report = String::from_utf8(output.stdout).unwrap();
        for package in ["linux 999.0.1.arch1-1", "linux-lts 999.0-1"] {
            assert!(report.contains(&format!("Kernel check incomplete: {package} is newer")));
        }
    }
}

#[test]
fn broken_warning_pipe_does_not_discard_the_report() {
    struct Closed;
    impl Write for Closed {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::ErrorKind::BrokenPipe.into())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    let host = Host {
        root: Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/arch")),
        command: &|program| {
            let mut command = stub(program);
            command.env("FAIL", "upstream");
            command
        },
    };
    let mut out = Vec::new();
    assert_eq!(
        host.start(View::All, false, &mut out, &mut Closed),
        ExitCode::SUCCESS
    );
    let report = String::from_utf8(out).unwrap();
    assert!(report.contains("CVE-2025-6020"));
    assert!(report.contains("Reduced coverage"));
}

#[test]
fn tracker_only_profile_omits_disabled_upstream_checks() {
    let profile = distro::Profile {
        bundled: false,
        curl: false,
        kernels: &[],
        ..distro::ARCH
    };
    let host = Host {
        root: Path::new("/"),
        command: &stub,
    };
    let (mut out, mut err) = (Vec::new(), Vec::new());
    host.scan(&profile, View::Vulnerable, false, &mut out, &mut err)
        .unwrap();
    assert!(err.is_empty());
    let report = String::from_utf8(out).unwrap();
    assert!(report.contains("Name coverage: Arch 2/4 (50.0%)\n"));
    assert!(report.contains("Package-CVE matches: 1 Arch\n"));
    assert!(!report.contains("combined"));
    assert!(!report.contains("upstream"));
    assert!(!report.contains("backports"));
    assert!(!report.contains("cross-checks"));
    assert!(!report.contains("Bundled advisory snapshot"));
}

#[test]
fn a_profile_without_available_sources_cannot_report_success() {
    let profile = distro::Profile {
        tracker: None,
        bundled: false,
        curl: false,
        kernels: &[],
        ..distro::ARCH
    };
    let host = Host {
        root: Path::new("/"),
        command: &stub,
    };
    let mut out = Vec::new();
    let err = host
        .scan(&profile, View::All, false, &mut out, &mut Vec::new())
        .unwrap_err();
    assert!(err.to_string().contains("no advisory sources available"));
    assert!(out.is_empty());
}

const CACHYOS_INFO: &str = include_str!("../tests/fixtures/cachyos/pacman-info.txt");

fn cachyos_start(view: View, info: &str, fail: &str) -> Output {
    let calls = AtomicUsize::new(0);
    let host = Host {
        root: Path::new(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/cachyos"
        )),
        command: &|program| {
            let nth = calls.fetch_add(1, Ordering::Relaxed);
            assert_eq!(program, ["pacman", "curl", "curl"][nth]);
            let mut command = stub(program);
            command.env("CACHYOS", "yes").env("FAIL", fail);
            if program == "pacman" {
                command.env("INFO", info);
            }
            command
        },
    };
    let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
    let status = host.start(view, false, &mut stdout, &mut stderr);
    // Valid inventories fetch exactly one curl feed and one KEV catalog.
    assert_eq!(
        calls.load(Ordering::Relaxed),
        if status == ExitCode::SUCCESS || fail.ends_with("kev") {
            3
        } else {
            1
        }
    );
    Output {
        status,
        stdout,
        stderr,
    }
}

#[test]
fn cachyos_reports_mixed_origins_and_only_its_selected_sources() {
    for only in [false, true] {
        let output = cachyos_start(
            if only { View::Vulnerable } else { View::All },
            CACHYOS_INFO,
            "",
        );
        assert_eq!(output.status, ExitCode::SUCCESS, "{output:?}");
        assert!(output.stderr.is_empty());
        let report = String::from_utf8(output.stdout).unwrap();
        assert!(report.starts_with("Vulscan | CachyOS | pacman"));
        assert!(report.contains("Limited distribution coverage"));
        assert!(report.contains(
            "Package origins: 5 CachyOS | 1 Arch Linux | 1 third-party | 1 local/unknown"
        ));
        assert!(report.contains("REPOSITORY"));
        assert!(report.contains("cachyos-core-v4"));
        assert!(report.contains("CVE-2026-125700"));
        assert_eq!(report.matches("[Upstream kernel match]").count(), 1);
        assert!(report.contains("Upstream releases only"));
        assert_eq!(report.matches("[CachyOS affected]").count(), 2);
        assert!(report.contains(
            "[CachyOS affected] Unknown | Integer overflow in aligned memory allocation"
        ));
        assert!(report.contains("Possible disclosure of stack data to a DNS resolver"));
        assert!(report.contains("CVE-2026-0861"));
        assert!(report.contains("CVE-2026-0915"));
        assert!(report.contains("fixed in 2.42+r50+g453e6b8dbab-2"));
        assert!(report.contains("https://github.com/CachyOS/CachyOS-PKGBUILDS/commit/"));
        assert!(report.contains("Reviewed CachyOS fixes in installed builds: 1"));
        assert_eq!(report.contains("CachyOS fixed CVE-2025-15281"), !only);
        assert_eq!(report.contains("linux-cachyos-headers"), !only);
        assert_eq!(report.contains("custom-repo"), !only);
        assert_eq!(report.contains("CVE-2025-6020"), !only); // PAM's upstream fix has no lower bound.
        assert!(!report.contains("CVE-2020-23922"));
        assert!(!report.contains("Arch Security Tracker"));
        assert!(!report.contains("security.archlinux.org"));
        assert!(!report.contains("Arch affected"));
        assert!(report.contains("8 packages scanned"));
        assert!(report.contains("Name coverage: CachyOS 2/8 (25.0%) | combined 5/8 (62.5%)"));
        assert!(report.contains("Package-CVE matches: 2 CachyOS, "));
    }
}

#[test]
fn cachyos_keeps_bundled_results_when_the_curl_feed_is_unavailable() {
    for fail in ["upstream", "malformed"] {
        let output = cachyos_start(View::Vulnerable, CACHYOS_INFO, fail);
        assert_eq!(output.status, ExitCode::SUCCESS);
        let report = String::from_utf8(output.stdout).unwrap();
        assert!(report.contains("Reduced coverage"));
        assert!(!report.contains("CVE-2026-125700"));
        assert!(report.contains("CVE-2026-0861"));
        assert!(report.contains("[Upstream kernel match]"));
        assert!(String::from_utf8_lossy(&output.stderr).contains("reduced coverage"));
    }
}

#[test]
fn cachyos_invalid_inventory_stops_before_any_download() {
    for (info, fail) in [(CACHYOS_INFO, "pacman"), ("Name: curl\n", ""), ("", "")] {
        let output = cachyos_start(View::All, info, fail);
        assert_eq!(output.status, ExitCode::FAILURE);
        assert!(output.stdout.is_empty());
        assert!(String::from_utf8_lossy(&output.stderr).contains("pacman"));
    }
}

#[test]
fn missing_or_unsafe_origin_cannot_enable_reviewed_fixes_or_hide_upstream_checks() {
    let info = "Name: glibc\nVersion: 2.42+r47+ga1d3294a5bed-2\n\nInstalled From: cachyos\x1b[0m\nName: curl\nVersion: 8.23.0-1.1";
    let output = cachyos_start(View::All, info, "");
    assert_eq!(output.status, ExitCode::SUCCESS);
    let report = String::from_utf8(output.stdout).unwrap();
    assert!(report.contains("2 local/unknown"));
    assert!(report.contains("without a recorded repository"));
    assert!(report.contains("CVE-2026-125700"));
    assert!(!report.contains("[CachyOS affected]"));
    assert!(!report.contains('\x1b'));
}

#[test]
fn cli_accepts_either_filter_order_and_rejects_repeated_flags() {
    let parse = |args: &[&str]| view(&args.iter().map(OsString::from).collect::<Vec<_>>());
    assert_eq!(parse(&["start"]), Some(View::All));
    assert_eq!(
        parse(&["start", "--vulnerable-only"]),
        Some(View::Vulnerable)
    );
    for args in [
        &["start", "--exploited-only"][..],
        &["start", "--exploited-only", "--vulnerable-only"],
        &["start", "--vulnerable-only", "--exploited-only"],
    ] {
        let mode = parse(args).unwrap();
        assert_eq!(mode, View::Exploited);
        let output = start(mode, &[]);
        assert_eq!(output.status, ExitCode::SUCCESS);
        let report = String::from_utf8(output.stdout).unwrap();
        assert!(report.contains("CVE-2025-6020 [KEV] added 2026-01-02"));
        assert!(!report.contains("CVE-2026-125700"));
        assert!(!report.contains("CVE-2020-23922"));
        assert!(report.contains("Showing only actionable KEV-listed CVEs"));
        assert!(report.contains("Actionable: 2 packages | 2 unique CVEs"));
        assert!(report.contains("combined 3/4 (75.0%)"));
        assert!(
            report.contains("CISA KEV actionable: 1 package | 1 unique CVE | 1 package-CVE pair")
        );
        assert!(
            report.contains("CISA KEV inconclusive: 1 package | 1 unique CVE | 1 package-CVE pair")
        );
    }
    for flag in ["--exploited-only", "--vulnerable-only"] {
        assert_eq!(parse(&["start", flag, flag]), None);
        assert_eq!(parse(&["start", flag, "--unknown"]), None);
    }
}

#[test]
fn kev_marks_inconclusive_results_without_promoting_them() {
    let output = start(View::All, &[]);
    assert_eq!(output.status, ExitCode::SUCCESS);
    let report = String::from_utf8(output.stdout).unwrap();
    assert!(report.contains("CISA KEV catalog: 2026.12.30 | released 2026-12-30T15:51:05.4745Z"));
    assert!(report.contains(kev::PAGE));
    let (review, matches) = report.split_once("Actionable version matches").unwrap();
    assert!(review.contains("CVE-2020-23922 [KEV] added 2026-01-03"));
    assert!(matches.contains("CVE-2025-6020 [KEV] added 2026-01-02"));
    assert!(matches.find("CVE-2025-6020").unwrap() < matches.find("CVE-2026-125700").unwrap());
    assert!(!matches.contains("CVE-2026-125700 [KEV]"));
    assert!(!matches.contains("CVE-2020-23922"));
}

#[test]
fn empty_exploited_filter_retains_nonlisted_and_inconclusive_totals() {
    let output = start(View::Exploited, &[("CURRENT", "yes")]);
    assert_eq!(output.status, ExitCode::SUCCESS);
    let report = String::from_utf8(output.stdout).unwrap();
    assert!(report.contains("No actionable KEV-listed CVEs"));
    assert!(!report.contains("No actionable version matches"));
    assert!(report.contains("Actionable: 1 package | 1 unique CVE"));
    assert!(
        report.contains("CISA KEV actionable: 0 packages | 0 unique CVEs | 0 package-CVE pairs")
    );
    assert!(report.contains("CISA KEV inconclusive: 1 package"));
    assert!(!report.contains("CVE-2025-6020"));
    assert!(!report.contains("CVE-2020-23922"));
}

#[test]
fn cachyos_kev_view_excludes_fixed_and_unlisted_revisions() {
    let output = cachyos_start(View::Exploited, CACHYOS_INFO, "");
    assert_eq!(output.status, ExitCode::SUCCESS);
    let report = String::from_utf8(output.stdout).unwrap();
    assert!(report.contains("CVE-2026-0861 [KEV] added 2026-01-04"));
    assert!(report.contains("[CachyOS affected] Unknown"));
    assert!(!report.contains("CVE-2026-0915"));
    assert!(!report.contains("CVE-2025-15281"));
    assert!(!report.contains("CVE-2025-6020"));
    assert!(report.contains("8 packages scanned"));
    assert!(report.contains("CISA KEV actionable: 1 package | 1 unique CVE | 1 package-CVE pair"));
    assert!(report.contains("CISA KEV inconclusive: 1 package"));
    assert!(report.contains("Reviewed CachyOS fixes in installed builds: 1"));
}

#[test]
fn kev_unavailable_never_looks_like_zero_matches() {
    for fail in ["kev", "malformed-kev"] {
        for mode in [View::All, View::Vulnerable, View::Exploited] {
            for output in [
                start(mode, &[("FAIL", fail)]),
                cachyos_start(mode, CACHYOS_INFO, fail),
            ] {
                assert!(!output.stderr.contains(&0x1b));
                let warning = String::from_utf8(output.stderr).unwrap();
                if mode == View::Exploited {
                    assert_eq!(output.status, ExitCode::FAILURE);
                    assert!(output.stdout.is_empty());
                    assert!(warning.contains("--exploited-only requires the CISA KEV catalog"));
                } else {
                    assert_eq!(output.status, ExitCode::SUCCESS);
                    assert!(warning.contains("warning: CISA KEV catalog unavailable"));
                    let report = String::from_utf8(output.stdout).unwrap();
                    assert!(
                        report
                            .contains("CISA KEV catalog unavailable. Exploitation status unknown.")
                    );
                    assert!(report.contains("CVE-2026-125700"));
                    assert!(!report.contains("CISA KEV actionable"));
                    assert!(!report.contains("CISA KEV inconclusive"));
                    assert!(!report.contains("[KEV]"));
                }
            }
        }
    }
}

#[test]
fn exploited_filter_requires_an_enabled_catalog_before_inventory() {
    let profile = distro::Profile {
        kev: false,
        ..distro::ARCH
    };
    let host = Host {
        root: Path::new("/"),
        command: &|program| panic!("unexpected command: {program}"),
    };
    let mut out = Vec::new();
    let error = host
        .scan(&profile, View::Exploited, false, &mut out, &mut Vec::new())
        .unwrap_err();
    assert!(error.to_string().contains("--exploited-only requires"));
    assert!(out.is_empty());
}
