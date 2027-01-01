use std::collections::HashMap;
use std::io;

use serde::Deserialize;

use crate::date::{self, Day};
use crate::validate::{cve, digits};

#[cfg(test)]
mod tests;

pub const URL: &str =
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
pub const PAGE: &str = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog";

pub struct Catalog {
    pub version: String,
    pub released: String,
    pub day: Day,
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

fn version(value: &str) -> bool {
    // CISA versions are dotted dates and can carry a revision suffix.
    let Some((base, suffix)) = value.split_at_checked(10) else {
        return false;
    };
    date::parse(base, b'.').is_some()
        && (suffix.is_empty()
            || (suffix.len() <= 10 && suffix.strip_prefix('.').is_some_and(digits)))
}

fn timestamp(value: &str) -> Option<Day> {
    let (day, time) = value.split_once('T')?;
    let time = time.strip_suffix('Z')?;
    let clock = match time.split_once('.') {
        Some((clock, fraction)) if fraction.len() <= 9 && digits(fraction) => clock,
        Some(_) => return None,
        None => time,
    };
    let mut parts = clock.split(':');
    let mut field = |max: &str| {
        parts
            .next()
            .is_some_and(|s| s.len() == 2 && digits(s) && s <= max)
    };
    let valid = field("23") && field("59") && field("59") && parts.next().is_none();
    date::parse(day, b'-').filter(|_| valid)
}

pub fn parse(raw: &[u8]) -> io::Result<Catalog> {
    let invalid = || io::Error::other("invalid CISA KEV catalog");
    let feed: Feed = serde_json::from_slice(raw).map_err(|_| invalid())?;
    if feed.count == 0
        || feed.count != feed.vulnerabilities.len()
        || !version(&feed.catalog_version)
    {
        return Err(invalid());
    }
    let day = timestamp(&feed.date_released).ok_or_else(invalid)?;
    // Both dates have canonical YYYY-MM-DD fields and dateReleased is UTC.
    let release_day = &feed.date_released[..10];
    let mut added = HashMap::with_capacity(feed.count);
    for entry in feed.vulnerabilities {
        if !cve(&entry.id)
            || entry.id.len() > "CVE-0000-".len() + 19
            || date::parse(&entry.added, b'-').is_none()
            || entry.added.as_str() > release_day
            || added.insert(entry.id, entry.added).is_some()
        {
            return Err(invalid());
        }
    }
    Ok(Catalog {
        version: feed.catalog_version,
        released: feed.date_released,
        day,
        added,
    })
}
