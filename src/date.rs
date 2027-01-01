use std::time::{SystemTime, UNIX_EPOCH};

use crate::validate::digits;

#[cfg(test)]
mod tests;

// Days since 1970-01-01 in UTC.
pub type Day = i64;

pub fn today() -> Day {
    day(SystemTime::now())
}

fn day(time: SystemTime) -> Day {
    // A clock set before 1970 is wrong by decades, so the exact day is irrelevant.
    time.duration_since(UNIX_EPOCH)
        .map_or(-1, |elapsed| (elapsed.as_secs() / 86_400) as Day)
}

// Accepts only existing dates from year 1, with four, two and two digits.
pub fn parse(value: &str, sep: u8) -> Option<Day> {
    let b = value.as_bytes();
    if b.len() != 10 || b[4] != sep || b[7] != sep || !value.is_ascii() {
        return None;
    }
    let number = |s: &str| s.parse::<Day>().ok().filter(|_| digits(s));
    let (year, month) = (number(&value[..4])?, number(&value[5..7])?);
    let day = number(&value[8..])?;
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let last = match month {
        2 if leap => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        1..=12 => 31,
        _ => return None,
    };
    if year == 0 || !(1..=last).contains(&day) {
        return None;
    }
    // Start each year in March, so that a leap day is always its last day.
    let (year, month) = if month > 2 {
        (year, month - 3)
    } else {
        (year - 1, month + 9)
    };
    let leap_days = year / 4 - year / 100 + year / 400;
    let day_of_year = (153 * month + 2) / 5 + day - 1;
    // 1970-01-01 is 719,468 days after March 1 of year 0.
    Some(365 * year + leap_days + day_of_year - 719_468)
}
