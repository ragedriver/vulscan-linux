use super::*;
use crate::tracker::Finding;
use Finding::{Affected, Earlier, Excluded, Possible};

const GROUP: &str = r#"[{
    "name": "AVG-2812",
    "packages": ["poppler-qt5", "poppler", "poppler-glib", "poppler-qt6"],
    "status": "Fixed",
    "severity": "Unknown",
    "type": "unknown",
    "affected": "22.08.0-1",
    "fixed": "22.08.0-2",
    "ticket": null,
    "issues": ["CVE-2022-38784", "CVE-2022-27337"],
    "advisories": []
}]"#;

fn example() -> Group {
    advisories(GROUP.as_bytes()).unwrap().remove(0)
}

#[test]
fn invalid_empty_or_unsafe_tracker_data_is_rejected() {
    for data in [
        "[]".to_owned(),
        "<html>error</html>".to_owned(),
        "[{}]".to_owned(),
        GROUP.replace("\"fixed\": \"22.08.0-2\",", ""),
        GROUP.replace("\"22.08.0-2\"", "null"),
        GROUP.replace("22.08.0-2", "22.08.0-1"),
        GROUP.replace("22.08.0-2", "21.01.0-1"),
        GROUP.replace("poppler-qt5", "poppler-qt6"),
        format!(
            "{},{}",
            GROUP.trim_end_matches(']'),
            GROUP.trim_start_matches('[')
        ),
        GROUP.replace("Fixed", "Unexpected"),
        GROUP.replace("CVE-2022-38784", "unrelated-token"),
        GROUP.replace("CVE-2022-38784", "CVE-2022-38784\\u001b[0m"),
        GROUP.replace("unknown", "arbitrary\\ntext"),
    ] {
        assert!(advisories(data.as_bytes()).is_err());
    }
}

#[test]
fn affected_is_inclusive_and_fixed_is_exclusive_with_arch_version_ordering() {
    let mut group = example();
    group.affected = "1:1.9-2".into();
    group.fixed = Some("1:1.10-3".into());
    for (installed, expected) in [
        ("99.0-1", Earlier),
        ("1:1.9-1", Earlier),
        ("1:1.9-2", Affected),
        ("1:1.10rc1-1", Affected),
        ("1:1.10-2", Affected),
        ("1:1.10-3", Excluded),
        ("1:1.10-10", Excluded),
        ("2:1.0-1", Excluded),
    ] {
        assert_eq!(
            group.finding(installed, pacman_vercmp),
            expected,
            "{installed}"
        );
    }
}

#[test]
fn status_and_unrecorded_fixes_control_confidence() {
    let mut group = example();
    group.status = Status::NotAffected;
    assert_eq!(group.finding("22.08.0-1", pacman_vercmp), Excluded);
    group.status = Status::Unknown;
    assert_eq!(group.finding("22.08.0-1", pacman_vercmp), Possible);
    assert_eq!(group.finding("22.08.0-2", pacman_vercmp), Excluded);
    group.status = Status::Vulnerable;
    group.fixed = None;
    assert_eq!(group.finding("22.07.0-1", pacman_vercmp), Earlier);
    assert_eq!(group.finding("22.08.0-1", pacman_vercmp), Affected);
    assert_eq!(group.finding("23.01.0-1", pacman_vercmp), Possible);
}

#[test]
fn the_total_number_of_package_and_cve_pairs_is_limited() {
    let feed = |groups: &[(usize, usize)]| {
        let rows = groups.iter().enumerate().map(|(i, &(packages, issues))| {
            serde_json::json!({
                "name": format!("AVG-{i}"), "status": "Unknown", "severity": "Unknown",
                "type": "unknown", "affected": "1.0-1", "fixed": null,
                "packages": (0..packages).map(|n| format!("p{n}")).collect::<Vec<_>>(),
                "issues": (0..issues).map(|n| format!("CVE-2026-{n:04}")).collect::<Vec<_>>(),
            })
        });
        serde_json::to_vec(&rows.collect::<Vec<_>>()).unwrap()
    };
    let mut groups = vec![(10, 100); PAIR_LIMIT / 1000];
    assert_eq!(advisories(&feed(&groups)).unwrap().len(), 250);
    assert!(advisories(&feed(&[(500, 500)])).is_ok());

    groups.push((1, 1));
    for groups in [&groups[..], &[(501, 500)]] {
        let error = advisories(&feed(groups)).err().unwrap();
        assert_eq!(
            error.to_string(),
            "Arch Security Tracker feed exceeds the limit of 250000 package-CVE pairs"
        );
    }
}

#[test]
fn every_text_field_is_limited_to_256_bytes() {
    let feed = |field: &str, text: String| {
        let mut groups: serde_json::Value = serde_json::from_str(GROUP).unwrap();
        *groups[0].pointer_mut(field).unwrap() = text.into();
        advisories(&serde_json::to_vec(&groups).unwrap())
    };
    for (field, start) in [
        ("/name", "AVG-"),
        ("/severity", "1"),
        ("/type", "1"),
        ("/affected", "0"), // below the fixed version
        ("/fixed", "99"),
        ("/packages/3", "1"),
        ("/issues/1", "CVE-2026-"),
    ] {
        let text = |length| format!("{start}{}", "0".repeat(length - start.len()));
        assert!(feed(field, text(256)).is_ok(), "{field}");
        assert!(feed(field, text(257)).is_err(), "{field}");
    }
}
