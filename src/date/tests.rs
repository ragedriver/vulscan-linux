use super::*;
use std::time::Duration;

#[test]
fn dates_convert_to_consecutive_days() {
    for (date, day) in [
        ("0001-01-01", -719_162),
        ("1600-02-29", -135_081),
        ("1969-12-31", -1),
        ("1970-01-01", 0),
        ("1999-12-31", 10_956),
        ("2000-02-29", 11_016),
        ("2026-12-31", 20_818),
        ("2027-01-01", 20_819),
        ("2028-02-29", 21_243),
        ("9999-12-31", 2_932_896),
    ] {
        assert_eq!(parse(date, b'-'), Some(day), "{date}");
    }
    // Four centuries cover every leap year rule.
    let first = parse("1800-01-01", b'-').unwrap();
    let mut next = first;
    for year in 1800..2200 {
        for month in 1..=12 {
            for day in 1..=31 {
                if let Some(found) = parse(&format!("{year}.{month:02}.{day:02}"), b'.') {
                    assert_eq!(found, next, "{year}-{month}-{day}");
                    next += 1;
                }
            }
        }
    }
    assert_eq!(next - first, 146_097);
}

#[test]
fn only_existing_dates_in_the_exact_format_are_accepted() {
    for date in [
        "",
        "2026-12-1",
        "2026-12-001",
        "2026.12.01",
        "2026-12.01",
        "2026.12-01",
        "2026/12/01",
        "0000-01-01",
        "2026-00-10",
        "2026-13-10",
        "2026-01-00",
        "2026-01-32",
        "2026-04-31",
        "2026-02-29",
        "1900-02-29",
        "2100-02-29",
        "+026-12-01",
        "2026-+1-01",
        "2026-12--1",
        "2026-12- 1",
        "2026-12-01\n",
        "2026-12-0\u{661}",
        "\u{661}26-12-01",
    ] {
        assert_eq!(parse(date, b'-'), None, "{date:?}");
    }
}

#[test]
fn clock_days_change_at_midnight_and_a_clock_before_1970_is_accepted() {
    let after = |seconds| day(UNIX_EPOCH + Duration::from_secs(seconds));
    assert_eq!((after(0), after(86_399), after(86_400)), (0, 0, 1));
    // 2027-01-01T00:00:00Z
    assert_eq!(
        (after(1_798_761_599), after(1_798_761_600)),
        (20_818, 20_819)
    );
    for seconds in [1, 86_400, 2_000_000_000] {
        assert_eq!(day(UNIX_EPOCH - Duration::from_secs(seconds)), -1);
    }
}
