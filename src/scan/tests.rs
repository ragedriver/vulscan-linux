use super::*;
use crate::{arch, report};

fn arch_group() -> Group {
    arch::advisories(
        br#"[{
        "name":"AVG-123", "packages":["package", "split"], "status":"Vulnerable",
        "severity":"High", "type":"multiple issues", "affected":"1:2.1-1", "fixed":null,
        "issues":["CVE-2026-1000","CVE-2026-1001","CVE-2026-1002"]
    }]"#,
    )
    .unwrap()
    .remove(0)
}

fn vendor() -> Vec<Advisory> {
    serde_json::from_str(r#"[
        {"packages":["package"], "issues":["CVE-2026-1000"], "severity":"Medium", "summary":"Earlier fix",
         "source":"https://example.org/a","ranges":[{"introduced":null,"fixed":"2.2"}]},
        {"packages":["package","upstream-only"], "issues":["CVE-2026-1001"], "severity":"Low", "summary":"In range",
         "source":"https://example.org/b","ranges":[{"introduced":"2.0","fixed":"2.5"}]}
    ]"#).unwrap()
}

fn render(scan: &Scan, only: bool, color: bool) -> String {
    let mut buf = Vec::new();
    report::write(&mut buf, scan, only, color).unwrap();
    String::from_utf8(buf).unwrap()
}

#[test]
fn mixed_group_filters_per_cve_preserves_unknowns_and_deduplicates() {
    let packages = arch::packages(
        b"package 1:2.2-1\nsplit 1:2.2-1\nupstream-only 2.4-1\npackage-git 1:2.3-1\n",
    )
    .unwrap();
    let mut duplicate = arch_group();
    duplicate.name = "AVG-999".into();
    let groups = [arch_group(), duplicate];
    let vendor = vendor();
    let s = scan(&packages, &groups, &vendor, &[]);
    assert_eq!(s.ruled_out, 1);
    assert_eq!(s.bundled_checks, 2);
    let all = render(&s, false, false);
    assert_eq!(all.matches("CVE-2026-1000").count(), 1); // only split
    assert_eq!(all.matches("CVE-2026-1001").count(), 3);
    assert_eq!(all.matches("CVE-2026-1002").count(), 2);
    assert!(all.contains("Arch 2/4 (50.0%)"));
    assert!(all.contains("combined 3/4 (75.0%)"));
    assert!(all.contains("1 without entries"));
    assert!(all.contains("Inconclusive: 2 packages"));
    assert!(all.contains("Actionable: 2 packages | 1 unique CVE"));
    assert!(all.contains("1 CVE ruled out by upstream ranges"));
    let only = render(&s, true, false);
    assert!(!only.contains("CVE-2026-1000"));
    assert!(!only.contains("CVE-2026-1002"));
    assert!(!only.contains("package-git"));
    assert!(!only.contains("split"));
    assert!(only.contains("upstream-only"));
    assert!(only.contains("4 packages scanned"));
    assert!(only.contains("combined 3/4 (75.0%)"));
}

#[test]
fn backports_and_not_affected_take_priority_over_vendor_versions() {
    let packages = arch::packages(b"package 1:2.1-2\n").unwrap();
    let mut g = arch_group();
    g.status = arch::Status::Fixed;
    g.fixed = Some("1:2.1-2".into());
    assert!(
        scan(&packages, &[g], &vendor(), &[]).packages[0]
            .matches
            .is_empty()
    );
    let mut g = arch_group();
    g.status = arch::Status::NotAffected;
    assert!(
        scan(&packages, &[g], &vendor(), &[]).packages[0]
            .matches
            .is_empty()
    );
}

#[test]
fn positive_vendor_range_can_precede_arch_observation() {
    let packages = arch::packages(b"package 1:2.0-1\n").unwrap();
    let report = render(
        &scan(&packages, &[arch_group()], &vendor(), &[]),
        true,
        false,
    );
    assert!(report.contains("CVE-2026-1001"));
    assert!(report.contains("https://example.org/b"));
    assert!(report.contains("fixed in 2.5"));
    assert!(!report.contains("CVE-2026-1000"));
}

#[test]
fn conflicting_bounds_are_visible_and_ambiguous_suffixes_cannot_suppress() {
    let packages = arch::packages(b"package 1:2.2-1\n").unwrap();
    let mut g = arch_group();
    g.affected = "1:2.2-1".into();
    let report = render(&scan(&packages, &[g], &vendor(), &[]), false, false);
    assert!(report.contains("Conflicting sources"));
    assert!(report.contains("CVE-2026-1000"));
    let packages = arch::packages(b"package 1:2.2+r1-1\n").unwrap();
    let report = render(
        &scan(&packages, &[arch_group()], &vendor(), &[]),
        false,
        false,
    );
    assert!(report.contains("CVE-2026-1000"));
    assert!(report.contains("0 inconclusive matches ruled out"));
    assert!(report.contains("Upstream comparison skipped"));
}

#[test]
fn widths_follow_long_fields_and_only_severity_is_colored() {
    let packages = arch::packages(
        b"package 1:2.1-1\nunusually-long-example-package-name 1:2026.1.5+g987654321abcd-1\n",
    )
    .unwrap();
    let groups = [arch_group()];
    let s = scan(&packages, &groups, &[], &[]);
    let plain = render(&s, false, false);
    assert!(!plain.contains('\x1b'));
    let lines = plain.lines().collect::<Vec<_>>();
    let start = lines.iter().find(|l| l.starts_with("PACKAGE")).unwrap();
    for line in lines
        .iter()
        .filter(|l| l.starts_with("package ") || l.starts_with("unusually-"))
    {
        assert_eq!(
            line.find(line.split_whitespace().nth(1).unwrap()),
            start.find("VERSION")
        );
        assert_eq!(
            line[start.find("RESULT").unwrap()..]
                .split_whitespace()
                .next(),
            line.split_whitespace().nth(2)
        );
    }
    let color = render(&s, false, true);
    assert!(color.contains("\x1b[31mHigh\x1b[0m"));
    assert_eq!(plain, color.replace("\x1b[31mHigh\x1b[0m", "High"));
}

#[test]
fn lists_large_groups_once_and_handles_arch_regressions() {
    let packages = arch::packages(b"package 1:2.1-1\nsplit 1:2.1-1\n").unwrap();
    let mut current = arch_group();
    current.issues = (1000..1108).map(|id| format!("CVE-2026-{id}")).collect();
    let mut previous = arch_group();
    previous.name = "AVG-999".into();
    previous.status = arch::Status::Fixed;
    previous.affected = "1:2.0-1".into();
    previous.fixed = Some("1:2.0-3".into());
    let report = render(
        &scan(&packages, &[previous, current], &[], &[]),
        false,
        false,
    );
    assert_eq!(report.matches("CVE-2026-").count(), 216);
    assert_eq!(report.matches("CVE-2026-1000").count(), 2);
    assert_eq!(report.matches("CVE-2026-1107").count(), 2);
    assert!(report.contains("108 unique CVEs"));
    assert!(
        !report
            .lines()
            .any(|line| line.matches("CVE-2026-").count() > 4)
    );
}

#[test]
fn pypi_bounds_include_last_affected_only_and_ignore_unrelated_package_names() {
    let advisory: Advisory = serde_json::from_str(
        r#"{
        "packages":["python-foo"],"issues":["CVE-2025-1234"],"severity":"Unknown",
        "summary":"Example","source":"https://example.org/advisory",
        "ranges":[{"introduced":"0","last_affected":"2.2.0"}]
    }"#,
    )
    .unwrap();
    let records = [advisory];
    for (version, expected) in [
        ("2.1-1", true),
        ("2.2-1", true),
        ("2.2.0-3", true),
        ("2.2.1-1", false),
    ] {
        let packages = BTreeMap::from([("python-foo", version), ("python-foo-git", version)]);
        let s = scan(&packages, &[], &records, &[]);
        assert_eq!(!s.packages[0].matches.is_empty(), expected);
        assert!(s.packages[1].matches.is_empty());
        let report = render(&s, true, false);
        assert_eq!(report.contains("last affected 2.2.0"), expected);
        assert!(!report.contains("range from 0"));
    }
}

#[test]
fn unknown_introduction_alone_is_reported_for_review() {
    let packages = arch::packages(b"package 1:2.0-1\n").unwrap();
    let rows = vendor();
    for groups in [vec![], vec![arch_group()]] {
        let scan = scan(&packages, &groups, &rows[..1], &[]);
        let report = render(&scan, false, false);
        assert!(report.contains("CVE-2026-1000"));
        assert!(report.contains("First affected version unknown"));
        assert!(report.contains("https://example.org/a"));
        assert!(scan.packages[0].matches.is_empty());
        assert!(!render(&scan, true, false).contains("CVE-2026-1000"));
    }
}

#[test]
fn contradictory_arch_groups_are_inconclusive_regardless_of_order() {
    let packages = arch::packages(b"package 1:2.1-1\n").unwrap();
    for status in [arch::Status::NotAffected, arch::Status::Fixed] {
        let mut negative = arch_group();
        negative.name = "AVG-777".into();
        negative.affected = "1:2.0-1".into();
        negative.fixed = Some("1:2.1-1".into());
        negative.status = status;
        let mut positive = arch_group();
        positive.affected = "1:2.0-2".into();
        positive.fixed = Some("1:2.2-1".into());
        positive.status = arch::Status::Fixed;
        let mut groups = [positive, negative];
        for _ in 0..2 {
            let scan = scan(&packages, &groups, &[], &[]);
            let report = render(&scan, false, false);
            assert!(report.contains("Conflicting sources"));
            assert!(report.contains("AVG-123"));
            assert!(report.contains("AVG-777"));
            assert!(scan.packages[0].matches.is_empty());
            assert!(!render(&scan, true, false).contains("CVE-2026-1000"));
            groups.reverse();
        }
    }
}

#[test]
fn upstream_disagreement_is_inconclusive_and_unknown_does_not_override_evidence() {
    let mut records = vendor();
    records[0].issues = records[1].issues.clone();
    let (a, b) = records.split_at(1);
    for (first, second) in [(a, b), (b, a)] {
        for (v, inside, conflict) in [
            ("2.1-1", true, false),  // unknown and inside
            ("2.2-1", false, true),  // outside and inside
            ("1.9-1", false, false), // unknown and outside
        ] {
            let input = BTreeMap::from([("package", v)]);
            let scan = scan(&input, &[], first, second);
            let report = render(&scan, false, false);
            assert_eq!(report.contains("Conflicting sources"), conflict);
            assert_eq!(report.contains("https://example.org/a"), conflict);
            assert_eq!(report.contains("https://example.org/b"), inside || conflict);
            assert_eq!(
                report.matches("CVE-2026-1001").count(),
                usize::from(inside || conflict)
            );
            assert_eq!(render(&scan, true, false).contains("CVE-2026-1001"), inside);
        }
    }
}
