use std::collections::HashMap;
use std::io;

use serde::Deserialize;

use crate::validate::cve;

#[cfg(test)]
mod tests;

pub const URL: &str =
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
pub const PAGE: &str = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog";

pub struct Catalog {
    pub version: String,
    pub released: String,
    added: HashMap<String, String>,
}

impl Catalog {
    pub fn added(&self, id: &str) -> Option<&str> {
        self.added.get(id).map(String::as_str)
    }
}

// Read only the metadata needed to label resolved CVEs. Descriptions, vendor
// names and remediation text cannot affect version matching or report output.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Feed {
    catalog_version: String,
    date_released: String,
    count: usize,
    vulnerabilities: Vec<Entry>,
}

#[derive(Deserialize)]
struct Entry {
    #[serde(rename = "cveID")]
    id: String,
    #[serde(rename = "dateAdded")]
    added: String,
}

fn digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

fn date(value: &str, sep: u8) -> bool {
    let b = value.as_bytes();
    if b.len() != 10 || b[4] != sep || b[7] != sep || !value.is_ascii() {
        return false;
    }
    let (year, month, day) = (&value[..4], &value[5..7], &value[8..]);
    if !digits(year) || !digits(month) || !digits(day) {
        return false;
    }
    let year = year.parse::<u16>().unwrap_or_default();
    let leap = year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
    let last = match month {
        "02" if leap => "29",
        "02" => "28",
        "04" | "06" | "09" | "11" => "30",
        "01" | "03" | "05" | "07" | "08" | "10" | "12" => "31",
        _ => return false,
    };
    year > 0 && day >= "01" && day <= last
}

fn version(value: &str) -> bool {
    // CISA versions are dotted dates and can carry a revision suffix.
    let Some((base, suffix)) = value.split_at_checked(10) else {
        return false;
    };
    date(base, b'.')
        && (suffix.is_empty()
            || (suffix.len() <= 10 && suffix.strip_prefix('.').is_some_and(digits)))
}

fn timestamp(value: &str) -> bool {
    let Some((day, time)) = value.split_once('T') else {
        return false;
    };
    let Some(time) = time.strip_suffix('Z') else {
        return false;
    };
    let clock = match time.split_once('.') {
        Some((clock, fraction)) if fraction.len() <= 9 && digits(fraction) => clock,
        Some(_) => return false,
        None => time,
    };
    let mut parts = clock.split(':');
    let mut field = |max: &str| {
        parts
            .next()
            .is_some_and(|s| s.len() == 2 && digits(s) && s <= max)
    };
    date(day, b'-') && field("23") && field("59") && field("59") && parts.next().is_none()
}

pub fn parse(raw: &[u8]) -> io::Result<Catalog> {
    let invalid = || io::Error::other("invalid CISA KEV catalog");
    let feed: Feed = serde_json::from_slice(raw).map_err(|_| invalid())?;
    if feed.count == 0
        || feed.count != feed.vulnerabilities.len()
        || !version(&feed.catalog_version)
        || !timestamp(&feed.date_released)
    {
        return Err(invalid());
    }
    // Both dates have canonical YYYY-MM-DD fields and dateReleased is UTC.
    let release_day = &feed.date_released[..10];
    let mut added = HashMap::with_capacity(feed.count);
    for entry in feed.vulnerabilities {
        if !cve(&entry.id)
            || entry.id.len() > "CVE-0000-".len() + 19
            || !date(&entry.added, b'-')
            || entry.added.as_str() > release_day
            || added.insert(entry.id, entry.added).is_some()
        {
            return Err(invalid());
        }
    }
    Ok(Catalog {
        version: feed.catalog_version,
        released: feed.date_released,
        added,
    })
}
