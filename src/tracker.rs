use serde::Deserialize;
use std::io;

use crate::inventory::Compare;

pub struct Tracker {
    pub name: &'static str,
    pub label: &'static str,
    pub url: &'static str,
    pub group_url: &'static str,
    pub parse: fn(&[u8]) -> io::Result<Vec<Group>>,
}

#[derive(Debug, Deserialize, PartialEq)]
pub enum Status {
    Fixed,
    Vulnerable,
    Unknown,
    #[serde(rename = "Not affected")]
    NotAffected,
}

#[derive(Deserialize)]
pub struct Group {
    pub name: String,
    pub packages: Vec<String>,
    pub status: Status,
    pub severity: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub affected: String,
    // The tracker explicitly sends null if no fixed version is recorded.
    #[serde(deserialize_with = "Deserialize::deserialize")]
    pub fixed: Option<String>,
    pub issues: Vec<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Finding {
    Earlier,
    Possible,
    Excluded,
    Affected,
}

impl Group {
    pub fn finding(&self, installed: &str, compare: Compare) -> Finding {
        if self.status == Status::NotAffected
            || self
                .fixed
                .as_ref()
                .is_some_and(|fixed| !compare(installed, fixed).is_lt())
        {
            return Finding::Excluded;
        }
        // "affected" identifies a known affected build. Older versions aren't
        // assumed vulnerable, and a newer build may have an unrecorded fix.
        let since = compare(installed, &self.affected);
        if since.is_lt() {
            Finding::Earlier
        } else if self.status == Status::Unknown || (self.fixed.is_none() && since.is_gt()) {
            Finding::Possible
        } else {
            Finding::Affected
        }
    }
}
