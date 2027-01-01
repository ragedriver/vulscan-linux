use super::*;

fn release(s: &str) -> Release {
    Release::parse(s).unwrap()
}

fn feed(rows: &str) -> Feed<'_> {
    parse(rows).unwrap()
}

#[test]
fn releases_compare_numerically_with_missing_components_as_zero() {
    assert_eq!(release("7.3"), release("7.3.0"));
    assert!(release("6.18.9") < release("6.18.10"));
    assert!(release("2.6.32.9") < release("2.6.33"));
    for (input, shown) in [
        ("0", "0.0"),
        ("7.3.0", "7.3"),
        ("7.3.11", "7.3.11"),
        ("2.6.32.70", "2.6.32.70"),
        ("4.0.0.1", "4.0.0.1"),
    ] {
        assert_eq!(release(input).to_string(), shown);
    }
    for s in [
        "",
        "7.",
        ".3",
        "7.3rc1",
        "+7.3",
        "7.-3",
        "7.3.1.2.3",
        "7.65536",
    ] {
        assert_eq!(Release::parse(s), None, "{s}");
    }
}

#[test]
fn boundaries_and_gaps_between_branches() {
    let feed = feed("# 2026-12-24\nCVE-2022-48626 U 4.20-5.4.179 5.11-5.15.23 5.16-5.16.9\n");
    for (v, affected) in [
        ("4.19.300", false),
        ("4.20", true),
        ("5.4.178", true),
        ("5.4.179", false),
        ("5.10.50", false),
        ("5.15.22", true),
        ("5.15.23", false),
        ("5.15.200", false),
        ("5.16", true),
        ("5.16.9", false),
        ("7.3", false),
    ] {
        let inside = matches!(feed.records[0].assess(release(v)), Exposure::Until(_));
        assert_eq!(inside, affected, "{v}");
    }
}

#[test]
fn clearing_release_skips_every_later_range() {
    let rows = feed(
        "# 2026-12-25
CVE-2026-1000 H 6.0-6.18.72 6.19-7.3.10
CVE-2026-1001 U 6.0-7.3
CVE-2026-1002 H 6.18-6.18.75
CVE-2026-1003 H 6.0-6.18.72 6.18.74-6.19
CVE-2026-1004 H 6.0-6.18.74
CVE-2026-1005 H 5.4-6.18.72 7.0-
CVE-2026-1006 H 6.0-7.1
CVE-2026-1007 H 6.0-6.18.72 6.18.74-
",
    );
    for (ids, clear, in_series, series_clear) in [
        // The largest matched fix, 7.3, is still inside the second 1000 range.
        (&[1000, 1001][..], ("7.3.10", 0), 1, Some("6.18.72")),
        (&[1000, 1002], ("6.18.75", 0), 2, Some("6.18.75")),
        (&[1001], ("7.3", 0), 0, Some("6.18.70")),
        // Both have a 6.18 fix, but no single 6.18 release clears both.
        (&[1003, 1004], ("6.19", 0), 2, None),
        // Leaving 6.18 for the 1006 fix enters the open 1005 range.
        (&[1005], ("6.18.72", 0), 1, Some("6.18.72")),
        (&[1005, 1006], ("7.1", 1), 1, Some("6.18.72")),
        // The 6.18 fix for 1002 enters the open 1007 range.
        (&[1002, 1007], ("6.18.75", 1), 2, None),
    ] {
        let ids: Vec<_> = ids.iter().map(|n| format!("CVE-2026-{n}")).collect();
        let records = rows.select(&ids.iter().map(String::as_str).collect::<Vec<_>>());
        assert_eq!(records.len(), ids.len());
        let fixes = fixes(&records, release("6.18.70"));
        assert_eq!((fixes.clear, fixes.open), (release(clear.0), clear.1));
        assert_eq!(fixes.in_series, in_series, "{ids:?}");
        assert_eq!(fixes.series_clear, series_clear.map(release), "{ids:?}");
    }
}

#[test]
fn an_open_range_has_no_end_and_must_come_last() {
    let feed = feed("# 2026-12-24\nCVE-2026-68086 U 5.4-7.1.4 7.2-\n");
    let record = &feed.records[0];
    assert!(matches!(record.assess(release("7.1.3")), Exposure::Until(v) if v == release("7.1.4")));
    assert!(matches!(record.assess(release("7.1.4")), Exposure::Outside));
    for v in ["7.2", "7.3.11", "9.0"] {
        assert!(matches!(record.assess(release(v)), Exposure::Open), "{v}");
    }
}

#[test]
fn coverage_ends_with_the_newest_listed_series() {
    let feed =
        feed("# 2026-12-24\nCVE-2026-1000 H 6.0-6.18.72 6.19-7.3.10\nCVE-2026-1001 H 7.0-7.4\n");
    for (v, covered) in [
        ("6.18.90", true),
        ("7.3.10", true),
        // A later point release of a known series is ordinary.
        ("7.3.25", true),
        // Mainline 7.4 is listed as a fix, but no 7.4 point release is.
        ("7.4", true),
        ("7.4.1", false),
        ("8.0", false),
    ] {
        assert_eq!(feed.covers(release(v)), covered, "{v}");
    }
    for (v, predates) in [
        ("5.10.50", false),
        ("6.18.72", false),
        ("6.18.73", true),
        ("7.3.10", false),
        ("7.3.11", true),
        ("7.4", true),
        ("8.0", true),
    ] {
        assert_eq!(feed.predates(release(v)), predates, "{v}");
    }
}

#[test]
fn selection_lists_severe_then_recent_records_first() {
    let rows = feed(
        "# 2026-12-25
CVE-2025-90000 H 6.0-7.0.1
CVE-2026-10000 H 6.0-7.0
CVE-2026-2000 C 6.0-7.0
CVE-2026-9999 H 6.0-7.0
",
    );
    let ids: Vec<_> = rows.records.iter().map(|r| r.id).collect();
    assert_eq!(
        rows.select(&ids).iter().map(|r| r.id).collect::<Vec<_>>(),
        [
            "CVE-2026-2000",
            "CVE-2026-10000",
            "CVE-2026-9999",
            "CVE-2025-90000"
        ]
    );
}

#[test]
fn invalid_bundled_rows_fail_closed() {
    let valid = "# 2026-12-25\nCVE-2026-1000 H 6.0-6.1\nCVE-2026-1001 U 6.0-6.1.1\n";
    assert!(parse(valid).is_ok());
    for (from, to) in [
        ("# 2026-12-25\n", ""),
        ("2026-12-25", "today"),
        ("2026-12-25", "2026-11-31"),
        ("CVE-2026-1000", "GSD-2026-1000"),
        ("CVE-2026-1000", "CVE-2026-1002"),
        ("CVE-2026-1000", "CVE-2026-1001"),
        ("H 6.0", "X 6.0"),
        ("H 6.0-6.1", "H"),
        ("H 6.0-6.1", "H 6.0"),
        ("H 6.0-6.1", "H -6.1"),
        ("H 6.0-6.1", "H 6.0- 6.2-6.3"),
        ("H 6.0-6.1", "H 6.0-6.1 6.1-6.3"),
        ("H 6.0-6.1", "H 6.2-6.3 6.0-6.1"),
        ("H 6.0-6.1", "H 6.1-6.1"),
        ("H 6.0-6.1", "H 6.2-6.1"),
        ("H 6.0-6.1", "H 6.0-6.1rc1"),
        ("H 6.0-6.1", "H  6.0-6.1"),
        ("H 6.0-6.1", "H 6.0-6.1 "),
    ] {
        assert!(parse(&valid.replace(from, to)).is_err(), "{from} -> {to}");
    }
    assert!(parse("# 2026-12-25\n").is_err());
    assert!(parse("").is_err());
}

#[test]
fn bundled_feed_is_valid_and_leaves_reviewed_rules_in_place() {
    let feed = bundled().unwrap();
    assert!(feed.records.len() > 20_000);
    let assess = |id: &str, v| {
        let i = feed.records.binary_search_by_key(&id, |r| r.id).unwrap();
        feed.records[i].assess(release(v))
    };
    assert!(matches!(
        assess("CVE-2022-48626", "5.15.22"),
        Exposure::Until(_)
    ));
    assert!(matches!(
        assess("CVE-2022-48626", "5.15.23"),
        Exposure::Outside
    ));
    // Stable series between a branch fix and a later mainline fix stay affected.
    assert!(matches!(
        assess("CVE-2026-93288", "7.1.13"),
        Exposure::Until(_)
    ));
    assert!(matches!(
        assess("CVE-2025-71074", "6.18.71"),
        Exposure::Until(_)
    ));
    // Affected since the first release, but fixed on this stable branch.
    assert!(matches!(
        assess("CVE-2026-139195", "6.18.64"),
        Exposure::Until(_)
    ));
    assert!(matches!(
        assess("CVE-2026-139195", "6.18.65"),
        Exposure::Outside
    ));
    for a in crate::upstream::bundled().unwrap() {
        if a.packages
            .iter()
            .any(|p| crate::distro::ARCH.supports_kernel(p))
        {
            for id in &a.issues {
                assert!(!feed.records.iter().any(|r| r.id == id), "{id}");
            }
        }
    }
}
