use amivuln_version::pacman_vercmp;
use serde::Deserialize;
use std::collections::{BTreeMap, HashSet};
use std::io;

#[cfg(test)]
mod tests;

pub fn token(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_graphic())
}

pub fn cve(s: &str) -> bool {
    let Some((year, id)) = s.strip_prefix("CVE-").and_then(|s| s.split_once('-')) else {
        return false;
    };
    year.len() == 4 && id.len() >= 4 && year.bytes().chain(id.bytes()).all(|b| b.is_ascii_digit())
}

pub fn packages(raw: &[u8]) -> io::Result<BTreeMap<&str, &str>> {
    let text =
        std::str::from_utf8(raw).map_err(|_| io::Error::other("pacman returned non-UTF-8 data"))?;
    let mut packages = BTreeMap::new();
    for (i, line) in text.lines().enumerate() {
        let invalid = || io::Error::other(format!("invalid pacman output on line {}", i + 1));
        let mut fields = line.split_ascii_whitespace();
        let (Some(name), Some(version), None) = (fields.next(), fields.next(), fields.next())
        else {
            return Err(invalid());
        };
        if !token(name) || !token(version) {
            return Err(invalid());
        }
        if packages.insert(name, version).is_some() {
            return Err(io::Error::other("pacman returned duplicate package names"));
        }
    }
    if packages.is_empty() {
        return Err(io::Error::other("pacman returned no installed packages"));
    }
    Ok(packages)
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
    fn valid(&self) -> bool {
        let valid_range = match &self.fixed {
            Some(fixed) => token(fixed) && pacman_vercmp(&self.affected, fixed).is_lt(),
            None => self.status != Status::Fixed,
        };
        let mut names = HashSet::new();
        self.name
            .strip_prefix("AVG-")
            .is_some_and(|id| !id.is_empty() && id.bytes().all(|b| b.is_ascii_digit()))
            && !self.packages.is_empty()
            && self.packages.iter().all(|s| token(s) && names.insert(s))
            && token(&self.severity)
            && !self.kind.trim().is_empty()
            && self.kind.bytes().all(|b| b == b' ' || b.is_ascii_graphic())
            && token(&self.affected)
            && valid_range
            && !self.issues.is_empty()
            && self.issues.iter().all(|s| cve(s))
    }

    pub fn finding(&self, installed: &str) -> Finding {
        if self.status == Status::NotAffected
            || self
                .fixed
                .as_ref()
                .is_some_and(|fixed| !pacman_vercmp(installed, fixed).is_lt())
        {
            return Finding::Excluded;
        }
        // "affected" identifies a known affected build. Older versions aren't
        // assumed vulnerable, and a newer build may have an unrecorded fix.
        let since = pacman_vercmp(installed, &self.affected);
        if since.is_lt() {
            Finding::Earlier
        } else if self.status == Status::Unknown || (self.fixed.is_none() && since.is_gt()) {
            Finding::Possible
        } else {
            Finding::Affected
        }
    }
}

pub fn advisories(raw: &[u8]) -> io::Result<Vec<Group>> {
    let groups: Vec<Group> = serde_json::from_slice(raw).map_err(|e| {
        io::Error::other(format!(
            "invalid Arch Security Tracker response at line {}, column {}",
            e.line(),
            e.column()
        ))
    })?;
    if groups.is_empty() {
        return Err(io::Error::other("empty Arch Security Tracker feed"));
    }
    let mut ids = HashSet::with_capacity(groups.len());
    for (i, group) in groups.iter().enumerate() {
        if !group.valid() || !ids.insert(&group.name) {
            return Err(io::Error::other(format!(
                "invalid or duplicate Arch Security Tracker record at position {}",
                i + 1
            )));
        }
    }
    Ok(groups)
}
