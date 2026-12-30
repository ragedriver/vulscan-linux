use super::*;

const FEED: &str = r#"{
    "catalogVersion":"2026.12.30",
    "dateReleased":"2026-12-30T15:51:05.4745Z",
    "count":2,
    "vulnerabilities":[
        {"cveID":"CVE-2025-1234","dateAdded":"2025-01-02","product":"Example"},
        {"cveID":"CVE-2024-123456","dateAdded":"2024-02-29"}
    ]
}"#;

#[test]
fn accepts_cisa_timestamps_and_version_revisions() {
    assert!(parse(FEED.replace("2025-01-02", "2026-12-30").as_bytes()).is_ok());
    for timestamp in [
        "2026-12-30T15:51:05.4745Z",
        "2026-12-30T15:51:05Z",
        "2026-12-30T23:59:59.123456789Z",
    ] {
        let text = FEED
            .replace("2026.12.30", "2026.12.30.2")
            .replace("2026-12-30T15:51:05.4745Z", timestamp);
        let catalog = parse(text.as_bytes()).unwrap();
        assert_eq!(catalog.version, "2026.12.30.2");
        assert_eq!(catalog.released, timestamp);
        assert_eq!(catalog.added("CVE-2025-1234"), Some("2025-01-02"));
        assert_eq!(catalog.added("CVE-2024-123456"), Some("2024-02-29"));
        assert_eq!(catalog.added("CVE-2025-12345"), None);
    }
}

#[test]
fn rejects_empty_or_inconsistent_catalogs_and_untrusted_metadata() {
    for malformed in [
        "not JSON".into(),
        r#"{"catalogVersion":"2026.12.30","dateReleased":"2026-12-30T15:51:05Z","count":0,"vulnerabilities":[]}"#.into(),
        FEED.replace("\"count\":2", "\"count\":3"),
        FEED.replace("\"count\":2", "\"count\":-1"),
        FEED.replace("2026.12.30", "2026.12.30.1\\u001b[0m"),
        FEED.replace("2026.12.30", "2026.02.29"),
        FEED.replace("2026.12.30", "2026.12.30."),
        FEED.replace("2026-12-30T", "2026-13-30T"),
        FEED.replace("15:51", "24:00"),
        FEED.replace("15:51", "00:60"),
        FEED.replace(".4745Z", ".Z"),
        FEED.replace(".4745Z", ".123Z\\n"),
        FEED.replace("CVE-2025-1234", "CVE-2024-123456"),
        FEED.replace("123456", "123"),
        FEED.replace("123456", "12345678901234567890"),
        FEED.replace("123456", "123456\\u001b[0m"),
        FEED.replace("2024-02-29", "2023-02-29"),
        FEED.replace("2024-02-29", "2024-04-31"),
        FEED.replace("2024-02-29", "2026-12-31"),
        FEED.replace("2024-02-29", "2024-02-29\\n"),
        FEED.replace("dateAdded", "unexpected"),
        FEED.replace("cveID", "other"),
    ] {
        assert!(parse(malformed.as_bytes()).is_err(), "{malformed}");
    }
}
