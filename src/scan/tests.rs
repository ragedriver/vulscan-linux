use super::*;
use crate::{
    arch, date,
    distro::ARCH,
    inventory::{Notices, pacman},
    kernel, report,
};

fn inventory<'a, const N: usize>(rows: [(&'a str, &'a str); N]) -> Packages<'a> {
    rows.into_iter()
        .map(|(name, version)| {
            (
                name,
                Installed {
                    version,
                    origin: Origin::Unknown,
                },
            )
        })
        .collect()
}

// Most tests cover sources other than the kernel feed.
fn scan<'a>(
    packages: &Packages<'a>,
    groups: &'a [Group],
    bundled: &'a [Advisory],
    curl: &'a [Advisory],
) -> Scan<'a> {
    super::scan(&ARCH, packages, groups, &[], bundled, curl, None)
}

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

fn options() -> report::Options<'static> {
    const NOTICES: &Notices = &Notices {
        shown: Vec::new(),
        hidden: 0,
    };
    report::Options {
        view: report::View::All,
        color: false,
        today: date::parse("2027-01-01", b'-').unwrap(),
        catalog: None,
        notices: NOTICES,
    }
}

fn render(scan: &Scan, only: bool, color: bool) -> String {
    let mut buf = Vec::new();
    let view = if only {
        report::View::Vulnerable
    } else {
        report::View::All
    };
    let options = report::Options {
        view,
        color,
        ..options()
    };
    report::write(&mut buf, scan, &options).unwrap();
    String::from_utf8(buf).unwrap()
}

#[test]
fn mixed_group_filters_per_cve_preserves_unknowns_and_deduplicates() {
    let packages = pacman::packages(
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
fn backports_and_not_affected_make_vendor_matches_inconclusive() {
    let packages = pacman::packages(b"package 1:2.1-2\n").unwrap();
    for (status, fixed, decision) in [
        (
            Status::Fixed,
            Some("1:2.1-2"),
            "Fixed | affected 1:2.1-1 | fixed in 1:2.1-2",
        ),
        (Status::NotAffected, None, "Not affected"),
        (Status::NotAffected, Some("1:2.3-1"), "Not affected"),
    ] {
        let mut g = arch_group();
        g.status = status;
        g.fixed = fixed.map(Into::into);
        let groups = [g];
        let mut vendor = vendor();
        let entry = |range: &str| {
            format!(
                "  [Inconclusive] High | multiple issues
    https://security.archlinux.org/AVG-123
    Tracker: {decision}
    Upstream match: https://example.org/b
    {range}
    Arch's decision covers only its own build. Vulscan doesn't check where this one came from.
    CVE-2026-1001
"
            )
        };
        let s = scan(&packages, &groups, &vendor, &[]);
        assert!(s.packages[0].matches.is_empty());
        let report = render(&s, false, false);
        assert!(
            report.contains(&entry("Upstream range from 2.0 | fixed in 2.5")),
            "{report}"
        );
        assert!(report.contains("package  1:2.1-2  1 inconclusive\n"));
        assert!(report.contains("Inconclusive: 1 package | 1 unique CVE\n"));
        assert!(report.contains("Actionable: 0 packages | 0 unique CVEs\n"));
        // An upstream range without a known start stays hidden.
        assert!(!report.contains("CVE-2026-1000"));
        let only = render(&s, true, false);
        assert!(!only.contains("CVE-2026-1001"));
        assert!(only.contains("Inconclusive: 1 package | 1 unique CVE (details hidden)\n"));

        vendor[1].ranges[0].introduced = Some("0".into());
        vendor[1].ranges[0].end = upstream::End::LastAffected("2.1".into());
        let report = render(&scan(&packages, &groups, &vendor, &[]), false, false);
        assert!(
            report.contains(&entry("Upstream: last affected 2.1")),
            "{report}"
        );
    }
}

#[test]
fn positive_vendor_range_can_precede_arch_observation() {
    let packages = pacman::packages(b"package 1:2.0-1\n").unwrap();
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
    let packages = pacman::packages(b"package 1:2.2-1\n").unwrap();
    let mut g = arch_group();
    g.affected = "1:2.2-1".into();
    let report = render(&scan(&packages, &[g], &vendor(), &[]), false, false);
    assert!(report.contains("Conflicting sources"));
    assert!(report.contains("CVE-2026-1000"));
    let packages = pacman::packages(b"package 1:2.2+r1-1\n").unwrap();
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
fn the_report_counts_only_hidden_inventory_messages() {
    let packages = inventory([("package", "1:2.1-1")]);
    let scan = scan(&packages, &[], &[], &[]);
    for (lines, end) in [
        (5, "    warning: 4\n\n"),
        (6, "    warning: 4\n    and 1 more\n\n"),
    ] {
        let stderr: String = (0..lines).map(|n| format!("warning: {n}\n")).collect();
        let notices = (ARCH.inventory.check)(stderr.as_bytes()).unwrap();
        let mut buf = Vec::new();
        let options = report::Options {
            notices: &notices,
            ..options()
        };
        report::write(&mut buf, &scan, &options).unwrap();
        let report = String::from_utf8(buf).unwrap();
        assert!(report.contains(end), "{report}");
        assert_eq!(report.contains(" more"), lines > 5);
    }
}

#[test]
fn widths_follow_long_fields_and_only_severity_is_colored() {
    let packages = pacman::packages(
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
    let packages = pacman::packages(b"package 1:2.1-1\nsplit 1:2.1-1\n").unwrap();
    let mut current = arch_group();
    current.issues = (1000..1108).map(|id| format!("CVE-2026-{id}")).collect();
    let mut previous = arch_group();
    previous.name = "AVG-999".into();
    previous.status = Status::Fixed;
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
        let packages = inventory([("python-foo", version), ("python-foo-git", version)]);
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
    let packages = pacman::packages(b"package 1:2.0-1\n").unwrap();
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
    let packages = pacman::packages(b"package 1:2.1-1\n").unwrap();
    for status in [Status::NotAffected, Status::Fixed] {
        let mut negative = arch_group();
        negative.name = "AVG-777".into();
        negative.affected = "1:2.0-1".into();
        negative.fixed = Some("1:2.1-1".into());
        negative.status = status;
        let mut positive = arch_group();
        positive.affected = "1:2.0-2".into();
        positive.fixed = Some("1:2.2-1".into());
        positive.status = Status::Fixed;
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

fn group(name: &str, status: Status, affected: &str, fixed: Option<&str>) -> Group {
    Group {
        name: name.into(),
        status,
        affected: affected.into(),
        fixed: fixed.map(Into::into),
        issues: vec!["CVE-2026-1000".into()],
        ..arch_group()
    }
}

// Describe how one build resolves, which must not depend on the feed order.
fn resolve(groups: &mut [Group], version: &str, vendor: &[Advisory]) -> String {
    let packages = inventory([("package", version)]);
    let mut results = Vec::new();
    for _ in 0..2 {
        for _ in 0..groups.len() {
            let scan = scan(&packages, groups, vendor, &[]);
            let p = &scan.packages[0];
            let mut result = vec![format!("{} ruled out", p.ruled_out)];
            for (label, details) in [("actionable", &p.matches), ("inconclusive", &p.review)] {
                result.extend(details.iter().map(|d| match d.reason {
                    Reason::Distribution(g) | Reason::Inconclusive(g) => {
                        format!("{label} {}", g.name)
                    }
                    Reason::TrackerConflict(a, b) => format!("{label} {} {}", a.name, b.name),
                    Reason::Excluded(g, Inside::Advisory(a, _)) => {
                        format!("{label} {} excludes {}", g.name, a.source)
                    }
                    Reason::Upstream(a, _) => format!("{label} {}", a.source),
                    _ => format!("{label} other"),
                }));
            }
            results.push(result.join(", "));
            groups.rotate_left(1);
        }
        groups.reverse();
    }
    assert!(results.iter().all(|r| *r == results[0]), "{results:?}");
    results.swap_remove(0)
}

#[test]
fn an_earlier_fix_does_not_hide_a_later_inconclusive_advisory() {
    let fix = || group("AVG-1", Status::Fixed, "1.0-1", Some("1.0-2"));
    for (status, exact) in [
        (Status::Vulnerable, "0 ruled out, actionable AVG-2"),
        (Status::Unknown, "0 ruled out, inconclusive AVG-2"),
    ] {
        let mut groups = [fix(), group("AVG-2", status, "2.0-1", None)];
        for (version, expected) in [
            ("1.0-2", "0 ruled out"),
            ("2.0-1", exact),
            ("2.0-2", "0 ruled out, inconclusive AVG-2"),
            ("2.1-1", "0 ruled out, inconclusive AVG-2"),
        ] {
            assert_eq!(resolve(&mut groups, version, &[]), expected, "{version}");
        }
    }

    // Upstream evidence can settle the later warning, as it does without a fix.
    let later = || group("AVG-2", Status::Vulnerable, "2.0-1", None);
    let mut vendor = vendor();
    vendor[1].issues = vendor[0].issues.clone();
    for (range, version, expected) in [
        (0, "2.1-1", "0 ruled out, inconclusive AVG-2"),
        (0, "2.2-1", "1 ruled out"),
        (1, "2.1-1", "0 ruled out, actionable https://example.org/b"),
        (1, "2.5-1", "1 ruled out"),
    ] {
        let vendor = &vendor[range..=range];
        assert_eq!(resolve(&mut [fix(), later()], version, vendor), expected);
        assert_eq!(resolve(&mut [later()], version, vendor), expected);
    }
}

#[test]
fn exclusions_still_hide_inconclusive_advisories_they_cover() {
    for (status, fixed, affected, expected) in [
        (Status::Fixed, Some("2.0-1"), "1.9-1", "0 ruled out"),
        (
            Status::Fixed,
            Some("2.0-1"),
            "2.0-1",
            "0 ruled out, inconclusive AVG-2",
        ),
        (Status::NotAffected, None, "2.0-1", "0 ruled out"),
        (Status::NotAffected, Some("1.0-2"), "2.0-1", "0 ruled out"),
    ] {
        let mut groups = [
            group("AVG-1", status, "1.0-1", fixed),
            group("AVG-2", Status::Vulnerable, affected, None),
        ];
        assert_eq!(resolve(&mut groups, "2.0-2", &[]), expected);
    }

    // An unaffected decision outranks both the earlier fix and the later warning.
    let mut groups = [
        group("AVG-1", Status::Fixed, "1.0-1", Some("1.0-2")),
        group("AVG-2", Status::Vulnerable, "2.0-1", None),
        group("AVG-3", Status::NotAffected, "1.0-1", None),
    ];
    assert_eq!(resolve(&mut groups, "2.0-2", &[]), "0 ruled out");

    // A later warning doesn't settle a conflict over an affected build.
    let mut groups = [
        group("AVG-1", Status::Fixed, "1.0-1", Some("2.0-1")),
        group("AVG-2", Status::Vulnerable, "2.5-1", None),
        group("AVG-3", Status::Fixed, "1.5-1", Some("4.0-1")),
    ];
    assert_eq!(
        resolve(&mut groups, "3.0-1", &[]),
        "0 ruled out, inconclusive AVG-3 AVG-1"
    );
}

#[test]
fn exclusions_keep_only_undisputed_upstream_matches() {
    let fix = |fixed| group("AVG-1", Status::Fixed, "1.0-1", Some(fixed));
    let unaffected = || group("AVG-1", Status::NotAffected, "1.0-1", None);
    let mut vendor = vendor();
    vendor[1].issues = vendor[0].issues.clone();
    let kept = "0 ruled out, inconclusive AVG-1 excludes https://example.org/b";
    let hidden = "0 ruled out";
    for (records, version, expected) in [
        (0..1, "2.1-1", hidden), // unknown start
        (0..1, "2.2-1", hidden), // outside
        (1..2, "1.9-1", hidden), // outside
        (1..2, "2.0-1", kept),
        (1..2, "2.5-1", hidden), // outside
        (0..2, "2.1-1", kept),   // unknown start and inside
        (0..2, "2.2-1", hidden), // outside and inside
    ] {
        let vendor = &vendor[records];
        let warning = || group("AVG-2", Status::Vulnerable, "1.5-1", None);
        for groups in [
            &mut vec![fix("1.9-1")],
            &mut vec![unaffected()],
            // These decisions also cover a warning about an earlier build.
            &mut vec![fix("1.9-1"), warning()],
            &mut vec![unaffected(), warning()],
        ] {
            assert_eq!(resolve(groups, version, vendor), expected, "{version}");
        }
    }

    // Other Arch advisories still decide how the same match is reported.
    for (status, affected, fixed, expected) in [
        (Status::Vulnerable, "2.2-1", None, "actionable AVG-2"),
        (Status::Fixed, "2.1-1", Some("2.3-1"), "actionable AVG-2"),
        (
            Status::Fixed,
            "1.5-1",
            Some("2.3-1"),
            "inconclusive AVG-2 AVG-1",
        ),
        (
            Status::Vulnerable,
            "2.1-1",
            None,
            "actionable https://example.org/b",
        ),
    ] {
        let mut groups = [fix("2.0-1"), group("AVG-2", status, affected, fixed)];
        assert_eq!(
            resolve(&mut groups, "2.2-1", &vendor[1..]),
            format!("0 ruled out, {expected}")
        );
    }
}

#[test]
fn excluded_matches_share_an_entry_per_advisory_pair_after_other_warnings() {
    let input = inventory([("package", "2.1-1")]);
    let records = |rows: &[(&str, &[u32])]| -> Vec<Advisory> {
        rows.iter()
            .map(|(name, ids)| Advisory {
                packages: vec!["package".into()],
                issues: ids.iter().map(|id| format!("CVE-2026-{id}")).collect(),
                source: format!("https://example.org/{name}"),
                ..vendor().remove(1)
            })
            .collect()
    };
    let mut unknown = vendor().remove(0);
    unknown.issues = vec!["CVE-2026-1006".into()];
    let mut vendor = records(&[("a", &[1003, 1001]), ("b", &[1002, 1004])]);
    vendor.push(unknown);
    let curl = records(&[("c", &[1000])]);
    let mut groups = [
        group("AVG-1", Status::NotAffected, "1.0-1", None),
        group("AVG-2", Status::Fixed, "1.0-1", Some("2.0-1")),
        group("AVG-3", Status::Unknown, "2.0-1", None),
    ];
    groups[0].issues = vec!["CVE-2026-1001".into(), "CVE-2026-1002".into()];
    groups[1].issues = ["CVE-2026-1003", "CVE-2026-1004", "CVE-2026-1000"]
        .map(Into::into)
        .into();
    groups[2].issues = vec!["CVE-2026-1005".into()];
    for _ in 0..groups.len() {
        groups.rotate_left(1);
        let s = scan(&input, &groups, &vendor, &curl);
        assert!(s.packages[0].matches.is_empty());
        let entries: Vec<_> = s.packages[0]
            .review
            .iter()
            .map(|d| match d.reason {
                Reason::Excluded(g, Inside::Advisory(a, _)) => {
                    (g.name.as_str(), &a.source[20..], d.issues.join(" "))
                }
                _ => ("", "", d.issues.join(" ")),
            })
            .collect();
        assert_eq!(
            entries,
            [
                ("", "", "CVE-2026-1005"),
                ("", "", "CVE-2026-1006"), // the last of the other reasons
                ("AVG-1", "b", "CVE-2026-1002"),
                ("AVG-1", "a", "CVE-2026-1001"),
                ("AVG-2", "c", "CVE-2026-1000"),
                ("AVG-2", "b", "CVE-2026-1004"),
                ("AVG-2", "a", "CVE-2026-1003"),
            ]
            .map(|(g, a, ids)| (g, a, ids.to_owned()))
        );
    }
}

#[test]
fn the_latest_inconclusive_advisory_is_kept_in_any_order() {
    for (fixed, builds, expected) in [
        ("1.0-2", ["2.0-1", "3.0-1", "2.5-1"], "AVG-3"),
        // Only the latest build follows the fix.
        ("2.9-1", ["2.0-1", "2.5-1", "3.0-1"], "AVG-4"),
        // Pacman's order differs from a text comparison.
        ("1.0-2", ["3.0-9", "3.0-10", "3.0-2"], "AVG-3"),
        ("1.0-2", ["3.0-1", "3.0-1", "2.0-1"], "AVG-3"),
        ("1.0-2", ["3.0-1", "3.0-1", "3.0-1"], "AVG-4"),
        // Pacman treats 1.0 as equal to both of the other builds.
        ("1.0-2", ["1.0-2", "1.0", "1.0-1"], "AVG-2"),
    ] {
        let [a, b, c] = builds;
        let mut groups = [
            group("AVG-1", Status::Fixed, "1.0-1", Some(fixed)),
            group("AVG-2", Status::Vulnerable, a, None),
            group("AVG-3", Status::Unknown, b, None),
            group("AVG-4", Status::Vulnerable, c, None),
        ];
        let expected = format!("0 ruled out, inconclusive {expected}");
        assert_eq!(resolve(&mut groups, "3.1-1", &[]), expected, "{builds:?}");
        assert_eq!(resolve(&mut groups[1..], "3.1-1", &[]), expected);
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
            let input = inventory([("package", v)]);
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

const KERNEL: &str = "# 2026-12-24
CVE-2026-1000 H 6.0-6.18.72 6.19-7.3.10
CVE-2026-1001 C 6.1-7.3
CVE-2026-1002 U 7.3-7.3.11
CVE-2026-20000 H 6.18.70-6.18.72
";

fn linux_group(status: &str, affected: &str, fixed: &str) -> Group {
    let json = format!(
        r#"[{{"name":"AVG-123","packages":["linux"],"status":"{status}","severity":"High",
        "type":"multiple issues","affected":"{affected}","fixed":{fixed},
        "issues":["CVE-2026-1000","CVE-2026-1002"]}}]"#
    );
    arch::advisories(json.as_bytes()).unwrap().remove(0)
}

#[test]
fn kernel_matches_are_grouped_per_package_and_counted_per_cve() {
    let feed = kernel::parse(KERNEL).unwrap();
    let packages =
        pacman::packages(b"linux 7.3.arch1-1\nlinux-lts 6.18.71-2\nlinux-zen 6.18.71.zen1-1\n")
            .unwrap();
    let s = super::scan(&ARCH, &packages, &[], &[], &[], &[], Some(&feed));
    let ids: Vec<_> = s.packages[0].matches[0].issues.clone();
    assert_eq!(ids, ["CVE-2026-1000", "CVE-2026-1002"]);
    assert_eq!(s.packages[1].matches[0].issues.len(), 3);
    assert!(!s.packages[2].upstream);

    let report = render(&s, false, false);
    assert_eq!(report.matches("[Kernel match]").count(), 2);
    assert!(report.contains("Bundled kernel CVE snapshot: 2026-12-24"));
    assert!(report.contains("[Kernel match] High | 2 upstream kernel CVEs"));
    assert!(report.contains("First release clear of all listed CVEs: 7.3.11"));
    assert!(report.contains("[Kernel match] Critical | 3 upstream kernel CVEs"));
    assert!(report.contains("Severity: 1 Critical, 2 High\n"));
    // The first fix, 6.18.72, leaves CVE-2026-1001, whose own fix enters another range.
    assert!(report.contains("First release clear of all listed CVEs: 7.3.10"));
    assert!(report.contains("Same release series: 6.18.72 clears 2, 1 without a listed fix"));
    assert!(report.contains("CVE-2026-1001  CVE-2026-20000  CVE-2026-1000\n"));
    assert!(report.contains("Actionable: 2 packages | 4 unique CVEs"));
    assert!(report.contains("Package-CVE matches: 0 Arch, 5 upstream"));
    assert!(render(&s, true, false).contains("[Kernel match]"));
    let color = render(&s, false, true);
    assert_eq!(
        report,
        color
            .replace("\x1b[31mHigh\x1b[0m", "High")
            .replace("\x1b[1;91mCritical\x1b[0m", "Critical")
    );
}

#[test]
fn arch_decisions_override_kernel_ranges() {
    let feed = kernel::parse(KERNEL).unwrap();
    // Releases before and after both upstream fixes.
    let (before, after) = ("7.3.9.arch1-2", "7.3.11.arch1-1");
    for (version, status, affected, fixed, matches, review) in [
        // The decision covers only Arch's own build, so the matches stay visible.
        (before, "Fixed", "7.3.9.arch1-1", r#""7.3.9.arch1-2""#, 0, 2),
        (before, "Not affected", "7.3.9.arch1-1", "null", 0, 2),
        // The decision settles a CVE whose kernel ranges exclude the release.
        (after, "Fixed", "7.3.9.arch1-1", r#""7.3.9.arch1-2""#, 0, 0),
        (after, "Not affected", "7.3.9.arch1-1", "null", 0, 0),
        (before, "Vulnerable", "7.3.9.arch1-2", "null", 1, 0),
        // A kernel match settles an advisory that Arch leaves open.
        (before, "Unknown", "7.3.8.arch1-1", "null", 1, 0),
    ] {
        let packages = inventory([("linux", version)]);
        let groups = [linux_group(status, affected, fixed)];
        let s = super::scan(&ARCH, &packages, &groups, &[], &[], &[], Some(&feed));
        let p = &s.packages[0];
        assert_eq!((p.matches.len(), p.review.len()), (matches, review));
        assert_eq!(s.kernel_checks, 2);
        assert_eq!(
            p.matches
                .iter()
                .any(|d| matches!(d.reason, Reason::Kernel(..))),
            status == "Unknown",
            "{status}"
        );
        let report = render(&s, false, false);
        for id in ["CVE-2026-1000", "CVE-2026-1002"] {
            let entry = format!(
                "    Upstream match: https://www.cve.org/CVERecord?id={id}
    Arch's decision covers only its own build. Vulscan doesn't check where this one came from.
    {id}
"
            );
            assert_eq!(report.contains(&entry), review == 2, "{report}");
        }
    }
}

#[test]
fn kernel_ranges_rule_out_stale_warnings_and_expose_conflicts() {
    let feed = kernel::parse(KERNEL).unwrap();
    let packages = pacman::packages(b"linux 7.3.11.arch1-2\n").unwrap();
    let stale = [linux_group("Vulnerable", "6.1.arch1-1", "null")];
    let s = super::scan(&ARCH, &packages, &stale, &[], &[], &[], Some(&feed));
    assert_eq!(s.ruled_out, 2);
    assert!(s.packages[0].matches.is_empty() && s.packages[0].review.is_empty());
    assert!(render(&s, false, false).contains("0 curl | 2 kernel"));

    let current = [linux_group("Vulnerable", "7.3.11.arch1-2", "null")];
    let s = super::scan(&ARCH, &packages, &current, &[], &[], &[], Some(&feed));
    let report = render(&s, false, false);
    assert!(s.packages[0].matches.is_empty());
    assert!(
        report.contains("Outside upstream range: https://www.cve.org/CVERecord?id=CVE-2026-1000")
    );

    // An unrecognized version can neither match nor rule anything out. The last
    // two look like releases, but no kernel release has those components.
    for (name, version) in [
        ("linux", "7.3.11rc1.arch1-2"),
        ("linux", "70000.1.arch1-1"),
        ("linux-lts", "7.3.11.0.1-1"),
    ] {
        let mut stale = linux_group("Vulnerable", "6.1.arch1-1", "null");
        stale.packages = vec![name.into()];
        let groups = [stale];
        let packages = inventory([(name, version)]);
        let s = super::scan(&ARCH, &packages, &groups, &[], &[], &[], Some(&feed));
        assert!(s.packages[0].unparsed && s.packages[0].matches.is_empty());
        assert_eq!(s.packages[0].review[0].issues.len(), 2, "{version}");
        assert_eq!((s.ruled_out, s.kernel_checks), (0, 0));
        assert!(render(&s, false, false).contains("Upstream comparison skipped for 1 "));
    }
}

#[test]
fn kernel_feed_replaces_a_reviewed_bound_without_a_conflict() {
    let feed = kernel::parse(KERNEL).unwrap();
    let rows: Vec<Advisory> = serde_json::from_str(
        r#"[{"packages":["linux"],"issues":["CVE-2026-1002"],"severity":"Unknown",
        "summary":"Reviewed","source":"https://example.org/a",
        "ranges":[{"introduced":"5.0","fixed":"7.3.5"}]},
        {"packages":["linux"],"issues":["CVE-2021-3752"],"severity":"Unknown",
        "summary":"Reviewed only","source":"https://example.org/b",
        "ranges":[{"introduced":null,"fixed":"9.0"}]}]"#,
    )
    .unwrap();
    for (version, grouped) in [
        ("7.3.10.arch1-1", 1),
        ("7.2.arch1-1", 2),
        ("7.3.11.arch1-1", 0),
    ] {
        let packages = inventory([("linux", version)]);
        let s = super::scan(&ARCH, &packages, &[], &[], &rows, &[], Some(&feed));
        let p = &s.packages[0];
        assert_eq!(p.matches.len(), usize::from(grouped > 0), "{version}");
        assert_eq!(p.matches.first().map_or(0, |d| d.issues.len()), grouped);
        // The reviewed rule for a CVE missing from the feed still applies.
        assert_eq!(p.review.len(), 1);
        assert_eq!(p.review[0].issues, ["CVE-2021-3752"]);
    }
}

fn tracked(package: &str, affected: &str, issue: &str) -> Group {
    let mut group = linux_group("Vulnerable", affected, "null");
    group.packages = vec![package.into()];
    group.issues = vec![issue.into()];
    group
}

#[test]
fn bundled_kernel_ranges_keep_unfixed_tracker_warnings() {
    let feed = kernel::bundled().unwrap();
    // Fixed only on the 7.2 branch, so 7.3 has no recorded fix.
    let groups = [tracked("linux", "7.3.4.arch1-1", "CVE-2026-98941")];
    let packages = inventory([("linux", "7.3.11.arch1-1")]);
    let s = super::scan(&ARCH, &packages, &groups, &[], &[], &[], Some(&feed));
    assert_eq!(s.ruled_out, 0);
    let review = &s.packages[0].review;
    assert!(
        review
            .iter()
            .any(|d| d.issues == ["CVE-2026-98941"] && matches!(d.reason, Reason::Inconclusive(_)))
    );

    // Unfixed on the 7.1 branch, but fixed later in mainline 7.2.
    let groups = [tracked("linux", "7.1.5.arch1-1", "CVE-2026-93288")];
    let packages = inventory([("linux", "7.1.13.arch1-1")]);
    let s = super::scan(&ARCH, &packages, &groups, &[], &[], &[], Some(&feed));
    assert_eq!(s.ruled_out, 0);
    let matches = &s.packages[0].matches;
    assert!(matches.iter().any(|d| d.issues.contains(&"CVE-2026-93288")));
}

#[test]
fn open_kernel_ranges_are_one_inconclusive_entry() {
    let feed = kernel::parse(
        "# 2026-12-24
CVE-2026-1000 H 5.4-7.1.4 7.2-
CVE-2026-1001 U 7.3-
CVE-2026-1002 C 7.0-7.3.11
",
    )
    .unwrap();
    let packages = inventory([("linux", "7.3.10.arch1-1")]);
    let s = super::scan(&ARCH, &packages, &[], &[], &[], &[], Some(&feed));
    let p = &s.packages[0];
    assert_eq!((p.matches.len(), p.review.len()), (1, 1));
    assert_eq!(p.matches[0].issues, ["CVE-2026-1002"]);
    assert_eq!(p.review[0].issues, ["CVE-2026-1000", "CVE-2026-1001"]);
    let report = render(&s, false, false);
    assert!(report.contains("[Inconclusive] High | 2 upstream kernel CVEs"));
    assert!(report.contains("Affected, with no later fix recorded"));
    assert!(report.contains("Inconclusive: 1 package | 2 unique CVEs"));
    let only = render(&s, true, false);
    assert!(!only.contains("CVE-2026-1001") && only.contains("CVE-2026-1002"));

    // An Arch decision still settles an open range.
    for (status, fixed) in [
        (Status::Fixed, Some("7.3.10.arch1-1")),
        (Status::NotAffected, None),
    ] {
        let mut group = tracked("linux", "7.3.9.arch1-1", "CVE-2026-1001");
        group.status = status;
        group.fixed = fixed.map(Into::into);
        let groups = [group];
        let s = super::scan(&ARCH, &packages, &groups, &[], &[], &[], Some(&feed));
        assert_eq!(s.packages[0].review.len(), 1);
        assert_eq!(s.packages[0].review[0].issues, ["CVE-2026-1000"]);
    }
}

#[test]
fn releases_newer_than_the_kernel_data_never_look_clean() {
    let feed = kernel::parse(KERNEL).unwrap();
    for (name, version) in [("linux", "8.0.1.arch1-1"), ("linux-lts", "8.0-1")] {
        let packages = inventory([(name, version)]);
        let s = super::scan(&ARCH, &packages, &[], &[], &[], &[], Some(&feed));
        let notice = format!(
            "Kernel check incomplete: {name} {version} is newer than the bundled kernel data."
        );
        for only in [false, true] {
            assert!(render(&s, only, false).contains(&notice));
        }
        assert!(render(&s, false, false).contains("newer than kernel data"));

        let groups = [tracked(name, "6.1-1", "CVE-2026-1000")];
        let s = super::scan(&ARCH, &packages, &groups, &[], &[], &[], Some(&feed));
        assert_eq!((s.ruled_out, s.kernel_checks), (0, 0));
        assert_eq!(s.packages[0].review[0].issues, ["CVE-2026-1000"]);
    }
    // A later point release gets the notice, but known fixes still rule out old flaws.
    let groups = [tracked("linux", "6.1-1", "CVE-2026-1000")];
    for (version, notice) in [("7.3.12.arch1-1", true), ("7.3.10.arch1-1", false)] {
        let packages = inventory([("linux", version)]);
        let s = super::scan(&ARCH, &packages, &groups, &[], &[], &[], Some(&feed));
        assert_eq!(s.ruled_out, 1);
        for only in [false, true] {
            let report = render(&s, only, false);
            assert_eq!(report.contains("Kernel check incomplete"), notice);
        }
    }
}

#[test]
fn only_tracked_cves_count_as_kernel_checks() {
    let feed = kernel::parse(KERNEL).unwrap();
    let packages = inventory([("linux", "7.3.9.arch1-1")]);
    let s = super::scan(&ARCH, &packages, &[], &[], &[], &[], Some(&feed));
    assert_eq!(s.packages[0].matches[0].issues.len(), 2);
    assert_eq!(s.kernel_checks, 0);
    let groups = [tracked("linux", "7.3.8.arch1-1", "CVE-2026-1002")];
    let s = super::scan(&ARCH, &packages, &groups, &[], &[], &[], Some(&feed));
    assert_eq!(s.kernel_checks, 1);
}

#[test]
fn kernel_entries_cap_ids_and_describe_series_fixes() {
    for (rows, fix, more, series) in [
        (12, "6.18.72", None, None),
        (13, "6.18.72", Some("and 1 more"), None),
        (12, "7.0", None, Some("No fix is listed in the 6.18 series")),
    ] {
        let mut text = String::from("# 2026-12-24\n");
        for i in 0..rows {
            text += &format!("CVE-2026-{} H 6.0-{fix}\n", 1000 + i);
        }
        text += "CVE-2026-9000 H 5.0-5.0.1\n";
        let feed = kernel::parse(&text).unwrap();
        let packages = inventory([("linux-lts", "6.18.70-1")]);
        let s = super::scan(&ARCH, &packages, &[], &[], &[], &[], Some(&feed));
        let report = render(&s, true, false);
        assert_eq!(report.matches("CVE-2026-").count(), 12);
        assert_eq!(report.contains(" more\n"), more.is_some());
        assert!(more.is_none_or(|m| report.contains(m)));
        // When the series fixes everything, the clearing release says it all.
        assert!(!report.contains("Same release series"));
        assert_eq!(report.contains("No fix is listed"), series.is_some());
        assert!(series.is_none_or(|m| report.contains(m)));
    }
}

#[test]
fn kernel_entry_says_when_no_release_clears_every_cve() {
    let feed =
        kernel::parse("# 2026-12-24\nCVE-2026-1000 H 5.4-7.1.4 7.2-\nCVE-2026-1001 U 7.0-7.3.1\n")
            .unwrap();
    let packages = inventory([("linux", "7.1.3.arch1-1")]);
    let s = super::scan(&ARCH, &packages, &[], &[], &[], &[], Some(&feed));
    let report = render(&s, true, false);
    assert!(report.contains("No release clears every listed CVE. 7.3.1 clears all but 1"));
    assert!(!report.contains("First release clear"));
    assert!(report.contains("Same release series: 7.1.4 clears 1, 1 without a listed fix"));
}

#[test]
fn disabled_tracker_cannot_suppress_upstream_matches() {
    let profile = Profile {
        tracker: None,
        ..ARCH
    };
    let input = inventory([("package", "1:2.1-2")]);
    let mut g = arch_group();
    g.status = Status::NotAffected;
    let groups = [g];
    let vendor = vendor();
    let scan = super::scan(&profile, &input, &groups, &[], &vendor, &[], None);
    assert!(!scan.packages[0].tracked);
    assert_eq!(scan.bundled_checks, 0);
    assert!(render(&scan, true, false).contains("CVE-2026-1001"));
}

#[test]
fn disabling_kernel_checks_also_excludes_reviewed_linux_bounds() {
    let profile = Profile {
        kernels: &[],
        ..ARCH
    };
    let input = inventory([("linux", "5.14.arch1-1"), ("pam", "1.7.0-2")]);
    let bundled = upstream::bundled().unwrap();
    let feed = kernel::parse(KERNEL).unwrap();
    let scan = super::scan(&profile, &input, &[], &[], &bundled, &[], Some(&feed));
    assert!(scan.kernel.is_none());
    assert!(!scan.packages[0].upstream);
    assert!(scan.packages[1].upstream);
    let report = render(&scan, false, false);
    assert!(!report.contains("CVE-2021-43976"));
    assert!(report.contains("CVE-2025-6020"));
}

#[test]
fn cachyos_requires_an_exact_custom_repository_build_for_each_cve() {
    use crate::{cachyos, distro::CACHYOS};
    let fixes = cachyos::bundled().unwrap();
    for origin in [
        Origin::CachyOS("cachyos"),
        Origin::CachyOS("cachyos-v4"),
        Origin::CachyOSRebuild("cachyos-core-v3"),
        Origin::CachyOSRebuild("cachyos-extra-znver4"),
        Origin::Arch("core"),
        Origin::ThirdParty("cachyos-experimental"),
        Origin::Unknown,
    ] {
        let custom = matches!(origin, Origin::CachyOS(_));
        for (version, affected, fixed) in [
            ("2.42+r47+ga1d3294a5bed-2", 2, 0),
            ("2.42+r47+ga1d3294a5bed-2.1", 0, 0),
            ("2.42+r50+g453e6b8dbab-2", 1, 2),
            ("2.42+r51+gcbf39c26b258-2", 0, 1),
            ("1:2.42+r51+gcbf39c26b258-2", 0, 0),
            ("2.42+r51+gcbf39c26b258-3", 0, 0),
        ] {
            let packages = BTreeMap::from([("glibc", Installed { version, origin })]);
            let scan = super::scan(&CACHYOS, &packages, &[], &fixes, &[], &[], None);
            let pkg = &scan.packages[0];
            assert_eq!(pkg.tracked, custom);
            assert_eq!(pkg.matches.len(), if custom { affected } else { 0 });
            assert_eq!(pkg.fixed.len(), if custom { fixed } else { 0 });
            if custom && affected + fixed == 0 {
                assert!(render(&scan, false, false).contains("no exact reviewed build match"));
            }
            if custom && affected == 1 {
                assert_eq!(pkg.matches[0].issues, ["CVE-2025-15281"]);
            }
        }
    }
}

#[test]
fn a_reviewed_fix_suppresses_only_its_own_cve_and_only_on_the_right_profile() {
    use crate::distro::CACHYOS;
    let fixes = [Fix {
        package: "package".into(),
        affected: "2.0-1".into(),
        fixed: "2.1-1".into(),
        cve: "CVE-2026-1001".into(),
        summary: "Example fix".into(),
        source: "https://example.org/fix".into(),
    }];
    let vendor = vendor();
    let mut group = arch_group();
    group.status = Status::NotAffected;
    let groups = [group];
    for (origin, version, applies) in [
        (Origin::CachyOS("cachyos-v3"), "2.1-1", true),
        (Origin::CachyOS("cachyos-v3"), "2.1-2", false),
        (Origin::Unknown, "2.1-1", false),
        (Origin::Arch("extra"), "2.1-1", false),
        (Origin::CachyOSRebuild("cachyos-extra-v4"), "2.1-1", false),
    ] {
        let input = BTreeMap::from([("package", Installed { version, origin })]);
        let scan = super::scan(&CACHYOS, &input, &groups, &fixes, &vendor, &[], None);
        let pkg = &scan.packages[0];
        assert_eq!(pkg.review[0].issues, ["CVE-2026-1000"]);
        assert_eq!(pkg.matches.is_empty(), applies);
        assert_eq!(pkg.fixed.len(), usize::from(applies));
        let arch = super::scan(&ARCH, &input, &[], &fixes, &vendor, &[], None);
        assert_eq!(arch.packages[0].matches[0].issues, ["CVE-2026-1001"]);
    }
}

#[test]
fn cachyos_kernel_allowlist_excludes_companions_and_development_versions() {
    use crate::distro::CACHYOS;
    let feed = kernel::parse(KERNEL).unwrap();
    for name in [
        "linux",
        "linux-lts",
        "linux-cachyos",
        "linux-cachyos-lts",
        "linux-cachyos-gcc",
        "linux-cachyos-hardened",
    ] {
        let input = inventory([(name, "7.3.9-2")]);
        let scan = super::scan(&CACHYOS, &input, &[], &[], &[], &[], Some(&feed));
        assert_eq!(scan.packages[0].matches.len(), 1, "{name}");
        let report = render(&scan, true, false);
        assert!(report.contains("[Upstream kernel match]"));
        let input = inventory([(name, "999.1.1-1")]);
        let scan = super::scan(&CACHYOS, &input, &[], &[], &[], &[], Some(&feed));
        assert!(render(&scan, true, false).contains("Kernel check incomplete"));
    }
    for name in [
        "linux-cachyos-headers",
        "linux-cachyos-lts-headers",
        "linux-cachyos-nvidia-open",
        "linux-cachyos-gcc-zfs",
        "linux-cachyos-rc",
        "linux-cachyos-bore",
    ] {
        let input = inventory([(name, "7.3.9-2")]);
        let scan = super::scan(&CACHYOS, &input, &[], &[], &[], &[], Some(&feed));
        assert!(!scan.packages[0].upstream, "{name}");
    }
    for version in ["7.3.9rc1-1", "7.3.9.r10-1", "7.3.9.arch1-1"] {
        let input = inventory([("linux-cachyos", version)]);
        let scan = super::scan(&CACHYOS, &input, &[], &[], &[], &[], Some(&feed));
        assert!(scan.packages[0].matches.is_empty());
        assert!(render(&scan, true, false).contains("Upstream comparison skipped"));
    }
}

fn render_kev(scan: &Scan, mode: report::View, numbers: &[u32]) -> String {
    let rows = numbers
        .iter()
        .map(|n| {
            serde_json::json!({
                "cveID": format!("CVE-2026-{n}"), "dateAdded":"2026-12-15"
            })
        })
        .collect::<Vec<_>>();
    let data = serde_json::json!({
        "catalogVersion":"2026.12.30", "dateReleased":"2026-12-30T00:00:00Z",
        "count": rows.len(), "vulnerabilities": rows,
    });
    let catalog = crate::kev::parse(data.to_string().as_bytes()).unwrap();
    let mut buf = Vec::new();
    let options = report::Options {
        view: mode,
        catalog: Some(&catalog),
        ..options()
    };
    report::write(&mut buf, scan, &options).unwrap();
    String::from_utf8(buf).unwrap()
}

#[test]
fn kev_filters_within_groups_preserving_severity_and_deduplicated_global_counts() {
    let input = inventory([("package", "1:2.1-1"), ("split", "1:2.1-1")]);
    let mut first = arch_group();
    first.name = "AVG-100".into();
    first.issues = vec!["CVE-2026-1009".into()];
    first.severity = "Critical".into();
    let groups = [first, arch_group()];
    let scan = scan(&input, &groups, &[], &[]);
    for mode in [
        report::View::All,
        report::View::Vulnerable,
        report::View::Exploited,
    ] {
        let report = render_kev(&scan, mode, &[1001, 1002, 9999]);
        let only = mode == report::View::Exploited;
        assert!(report.contains("Actionable: 2 packages | 4 unique CVEs"));
        assert!(report.contains("Package-CVE matches: 8 Arch, 0 upstream"));
        assert!(
            report
                .contains("CISA KEV actionable: 2 packages | 2 unique CVEs | 4 package-CVE pairs")
        );
        assert_eq!(report.matches("CVE-2026-1001 [KEV]").count(), 2);
        assert_eq!(report.matches("CVE-2026-1002 [KEV]").count(), 2);
        assert!(!report.contains("CVE-2026-9999"));
        assert_eq!(report.contains("CVE-2026-1000"), !only);
        assert_eq!(report.contains("CVE-2026-1009"), !only);
        assert_eq!(report.contains("1 actionable"), only);
        assert_eq!(report.matches("[Arch affected] High |").count(), 2);
        if !only {
            assert!(report.find("AVG-123").unwrap() < report.find("AVG-100").unwrap());
            assert!(report.contains("[Arch affected] Critical |"));
        }
    }
}

#[test]
fn kev_does_not_turn_distro_exclusions_or_conflicts_into_matches() {
    let input = inventory([("package", "1:2.1-2")]);
    let vendor = vendor();
    let mut negative = arch_group();
    negative.status = Status::Fixed;
    negative.fixed = Some("1:2.1-2".into());
    let groups = [negative];
    let excluded = scan(&input, &groups, &vendor, &[]);
    for mode in [
        report::View::All,
        report::View::Vulnerable,
        report::View::Exploited,
    ] {
        let report = render_kev(&excluded, mode, &[1001]);
        let all = mode == report::View::All;
        assert_eq!(
            report.contains("    CVE-2026-1001 [KEV] added 2026-12-15\n"),
            all
        );
        assert_eq!(report.contains("CVE-2026-1001"), all);
        assert!(report.contains("CISA KEV actionable: 0 packages"));
        assert!(
            report
                .contains("CISA KEV inconclusive: 1 package | 1 unique CVE | 1 package-CVE pair\n")
        );
    }

    let mut positive = arch_group();
    positive.affected = "1:2.1-2".into();
    let mut negative = arch_group();
    negative.name = "AVG-456".into();
    negative.status = Status::NotAffected;
    let groups = [positive, negative];
    let conflict = scan(&input, &groups, &[], &[]);
    let report = render_kev(&conflict, report::View::All, &[1001]);
    assert!(report.contains("Conflicting sources"));
    assert!(report.contains("CVE-2026-1001 [KEV]"));
    assert!(report.contains("CISA KEV inconclusive: 1 package"));
    let only = render_kev(&conflict, report::View::Exploited, &[1001]);
    assert!(!only.contains("CVE-2026-1001"));
    assert!(only.contains("CISA KEV actionable: 0 packages"));
}

#[test]
fn kev_kernel_calculations_use_the_selected_set_before_truncation() {
    let mut text = String::from("# 2026-12-24\n");
    // All thirteen listed records are lower severity than the unlisted one.
    // The oldest listed record is outside the display cap but fixes last.
    text += "CVE-2026-1000 L 6.0-6.18.75\n";
    for i in 1001..=1012 {
        text += &format!("CVE-2026-{i} L 6.0-6.18.71\n");
    }
    text += "CVE-2026-1013 C 6.0-6.18.80\nCVE-2026-1014 H 6.0-\n";
    let feed = kernel::parse(&text).unwrap();
    let input = inventory([("linux-lts", "6.18.70-1")]);
    let scan = super::scan(&ARCH, &input, &[], &[], &[], &[], Some(&feed));
    let listed = (1000..=1012).chain([1014]).collect::<Vec<_>>();
    for mode in [
        report::View::All,
        report::View::Vulnerable,
        report::View::Exploited,
    ] {
        let report = render_kev(&scan, mode, &listed);
        let only = mode == report::View::Exploited;
        assert_eq!(report.matches("[Kernel match]").count(), 1);
        assert_eq!(
            report.matches(" [KEV] added").count(),
            if mode == report::View::All { 13 } else { 12 }
        );
        assert!(!report.contains("CVE-2026-1000"));
        assert!(report.contains("CVE-2026-1012 [KEV]"));
        assert!(!report.contains("CVE-2026-1013"));
        assert_eq!(
            report.contains("CVE-2026-1014 [KEV]"),
            mode == report::View::All
        );
        assert!(
            report
                .contains("CISA KEV actionable: 1 package | 13 unique CVEs | 13 package-CVE pairs")
        );
        assert!(report.contains("CISA KEV inconclusive: 1 package | 1 unique CVE"));
        if only {
            assert!(report.contains("[Kernel match] Low | 13 upstream kernel CVEs"));
            assert!(report.contains("Severity: 13 Low"));
            assert!(report.contains("First release clear of all listed CVEs: 6.18.75"));
            assert!(report.contains("and 1 more (1 KEV-listed)"));
        } else {
            assert!(report.contains("[Kernel match] Critical | 14 upstream kernel CVEs"));
            assert!(report.contains("Severity: 1 Critical, 13 Low"));
            assert!(report.contains("First release clear of all listed CVEs: 6.18.80"));
            assert!(report.contains("and 2 more (1 KEV-listed)"));
        }
    }
}

#[test]
fn each_source_is_checked_for_its_own_age_in_every_view() {
    let mut feed = kernel::parse("# 2026-12-24\nCVE-2026-1000 U 6.0-7.3.2\n").unwrap();
    let mut catalog = crate::kev::parse(
        br#"{"catalogVersion":"2026.12.30", "dateReleased":"2026-12-30T23:59:59Z", "count":1,
            "vulnerabilities":[{"cveID":"CVE-2026-1000", "dateAdded":"2026-12-15"}]}"#,
    )
    .unwrap();
    assert_eq!(Some(feed.day), date::parse("2026-12-24", b'-'));
    assert_eq!(Some(catalog.day), date::parse("2026-12-30", b'-'));

    let warning = |source: &str, age: i64| match age {
        ..=-2 => format!(
            "    Warning: this {source} is dated in the future. Check this computer's clock."
        ),
        31.. if source == "catalog" => format!(
            "    Warning: this catalog is {age} days old. Recently listed CVEs may be missing."
        ),
        31.. => format!(
            "    Warning: this snapshot is {age} days old. A newer Vulscan release may have newer data."
        ),
        _ => String::new(),
    };
    let input = inventory([("linux", "7.3.arch1-1")]);
    let snapshot = report::snapshot().unwrap();
    for ages in [
        [0, 0, 0],
        [30, 30, 30],
        [-1, -1, -1],
        [31, 0, 0],
        [0, 31, 0],
        [0, 0, 31],
        [-2, 0, 0],
        [0, -2, 0],
        [0, 0, -2],
        [31, 400, 32],
        [-2, 31, -400],
    ] {
        let today = snapshot + ages[0];
        feed.day = today - ages[1];
        catalog.day = today - ages[2];
        let scan = super::scan(&ARCH, &input, &[], &[], &[], &[], Some(&feed));
        for view in [
            report::View::All,
            report::View::Vulnerable,
            report::View::Exploited,
        ] {
            let options = report::Options {
                view,
                today,
                catalog: Some(&catalog),
                ..options()
            };
            let mut buf = Vec::new();
            report::write(&mut buf, &scan, &options).unwrap();
            let report = String::from_utf8(buf).unwrap();
            let lines: Vec<_> = report.lines().collect();
            let mut expected = 0;
            for (start, source, age) in [
                ("Bundled advisory snapshot: ", "snapshot", ages[0]),
                ("Bundled kernel CVE snapshot: ", "snapshot", ages[1]),
                ("CISA KEV catalog: ", "catalog", ages[2]),
            ] {
                let warning = warning(source, age);
                let i = lines.iter().position(|l| l.starts_with(start)).unwrap();
                if !warning.is_empty() {
                    assert_eq!(lines[i + 1], warning);
                    expected += 1;
                }
            }
            assert_eq!(report.matches("Warning").count(), expected, "{report}");
        }
    }
}
