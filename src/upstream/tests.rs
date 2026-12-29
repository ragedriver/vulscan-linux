use super::*;

const FEED: &str = r#"[{
    "aliases": ["CVE-2026-125700"],
    "summary": "Example from curl",
    "database_specific": {"package":"curl","affects":"lib","severity":"Low"},
    "affected":[{"ranges":[
        {"type":"SEMVER","events":[
            {"introduced":"7.7"},{"fixed":"8.14.4"},
            {"introduced":"8.15.0"},{"fixed":"8.16.3"},
            {"introduced":"8.21.0"},{"fixed":"8.21.0"}
        ]},
        {"type":"GIT","events":[{"introduced":"deadbeef"}]}
    ]}]
}]"#;

#[test]
fn curl_distinguishes_library_issues_and_disjoint_release_branches() {
    let a = curl(FEED.as_bytes()).unwrap().remove(0);
    assert!(a.packages.iter().any(|n| n == "curl"));
    assert!(a.packages.iter().any(|n| n == "lib32-curl"));
    assert!(a.packages.iter().any(|n| n == "libcurl-gnutls"));
    assert_eq!(a.ranges.len(), 2);
    for (version, matches) in [
        ("7.6.1", false),
        ("7.7", true),
        ("8.14.4", false),
        ("8.14.9", false),
        ("8.15.0", true),
        ("8.16.3", false),
        ("8.21.0", false),
    ] {
        assert_eq!(
            matches!(a.assess("curl", version), Assessment::Inside(_)),
            matches,
            "{version}"
        );
    }
    let tool = curl(FEED.replace("\"lib\"", "\"tool\"").as_bytes())
        .unwrap()
        .remove(0);
    assert_eq!(tool.packages, ["curl"]);
}

#[test]
fn curl_keeps_the_cve_alongside_other_aliases() {
    let aliases = FEED.replace("[\"CVE-", "[\"GHSA-1234-5678-abcd\", \"CVE-");
    let a = curl(aliases.as_bytes()).unwrap().remove(0);
    assert_eq!(a.issues, ["CVE-2026-125700"]);
    assert!(a.source.ends_with("/CVE-2026-125700.html"));
    let malformed = aliases.replace("CVE-2026-125700", "CVE-2026-bad");
    assert!(curl(malformed.as_bytes()).is_err());
}

#[test]
fn invalid_curl_data_fails_closed() {
    for s in [
        String::from("[]"),
        String::from("not JSON"),
        FEED.replace("CVE-2026-125700", "example/redirect"),
        FEED.replace("Example", "Example\\u001b[0m"),
        FEED.replace("Low", "Low\\n"),
        FEED.replace("8.14.4", "6.0"),
        FEED.replace("fixed", "introduced"),
        FEED.replace("8.15.0", "8.15rc"),
        FEED.replace("SEMVER", "GIT"),
        FEED.replace("\"lib\"", "\"unknown\""),
    ] {
        assert!(curl(s.as_bytes()).is_err());
    }
}

#[test]
fn compare_stable_versions_only_and_only_strip_package_metadata() {
    assert_eq!(release("pam", "2:1.7.4-1.1").as_deref(), Some("1.7.4"));
    for v in [
        "1.7.4rc1-1",
        "1.7.4+r2-1",
        "1.7.4-foo",
        "a:1.7.4-1",
        "1..2-1",
    ] {
        assert_eq!(release("pam", v), None);
    }
    assert!(compare_releases("python-wheel", "1.2.0.0", "1.2").is_eq());
    assert!(compare_releases("python-wheel", "1.2.10", "1.2.9").is_gt());
    assert!(compare_releases("pam", "1.2.0", "1.2").is_gt());
}

#[test]
fn only_the_stable_linux_package_allows_a_trailing_arch_build_number() {
    assert_eq!(
        release("linux", "7.3.11.arch1-2").as_deref(),
        Some("7.3.11")
    );
    assert_eq!(release("linux", "6.17.arch10-1").as_deref(), Some("6.17"));
    for version in [
        "7.3rc1.arch1-2",
        "7.3.arch-1",
        "7.3.arch1+git-1",
        "7.3.r11.arch2-1",
        "7.3.arch1.rc1-2",
    ] {
        assert_eq!(release("linux", version), None, "{version}");
    }
    assert_eq!(release("linux-lts", "7.3.11.arch1-2"), None);
}

#[test]
fn openssl_release_letters_follow_the_plain_release() {
    let records = bundled().unwrap();
    let a = records
        .iter()
        .find(|a| a.issues.iter().any(|s| s == "CVE-2022-2068"))
        .unwrap();
    for (v, inside) in [
        ("1.0.2z", true),
        ("1.0.2.za", true),
        ("1.0.2zf", false),
        ("1.1.1", true),
        ("1.1.1.o", true),
        ("1.1.1p", false),
        ("3.0.3", true),
        ("3.0.4", false),
        ("4.1.1", false),
    ] {
        let v = release("lib32-openssl-3", &format!("1:{v}-2")).unwrap();
        assert_eq!(
            matches!(a.assess("lib32-openssl-3", &v), Assessment::Inside(_)),
            inside,
            "{v}"
        );
    }
    assert_eq!(release("openssl", "1.1.1rc-1"), None);
    assert_eq!(release("pam", "1.1.1.o-1"), None);
}

#[test]
fn an_upper_bound_alone_only_rules_out() {
    let records = bundled().unwrap();
    let a = records
        .iter()
        .find(|a| a.issues.iter().any(|s| s == "CVE-2021-38185"))
        .unwrap();
    assert!(matches!(a.assess("cpio", "2.13"), Assessment::Unknown));
    assert!(matches!(a.assess("cpio", "2.15"), Assessment::Outside));
}

#[test]
fn cachyos_kernels_use_only_known_numeric_stable_releases() {
    for name in [
        "linux-cachyos",
        "linux-cachyos-lts",
        "linux-cachyos-gcc",
        "linux-cachyos-hardened",
    ] {
        assert_eq!(release(name, "1:6.18.69-1.1").as_deref(), Some("6.18.69"));
        assert_eq!(release(name, "7.4.0-6").as_deref(), Some("7.4.0"));
        for version in [
            "7-1",
            "7.4.0.1-2",
            "7.4.0.arch1-1",
            "7.4rc1-1",
            "7.4.0+dev-1",
            "7.4.0.r3-2",
            "7.4.0-foo",
        ] {
            assert_eq!(release(name, version), None, "{name} {version}");
        }
    }
}
