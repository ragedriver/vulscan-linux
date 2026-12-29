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
