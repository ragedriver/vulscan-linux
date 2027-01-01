use amivuln_version::pacman_vercmp;
use std::collections::HashSet;
use std::io;

use crate::tracker::{Group, Status, Tracker};
use crate::validate::{cve, token};

#[cfg(test)]
mod tests;

pub const TRACKER: Tracker = Tracker {
    name: "Arch Security Tracker",
    label: "Arch",
    url: "https://security.archlinux.org/issues/all.json",
    group_url: "https://security.archlinux.org/",
    parse: advisories,
};

// Matching handles each package and CVE pair of a group. The full feed had 8,233
// pairs in January 2027, but a small feed can describe billions.
const PAIR_LIMIT: usize = 250_000;
// Each pair compares versions and can print every field. Real fields have at most
// 31 bytes.
const FIELD_LIMIT: usize = 256;

impl Group {
    fn bounded(&self) -> bool {
        [&self.name, &self.severity, &self.kind, &self.affected]
            .into_iter()
            .chain(&self.fixed)
            .chain(&self.packages)
            .chain(&self.issues)
            .all(|field| field.len() <= FIELD_LIMIT)
    }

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
    let mut pairs = 0_usize;
    for (i, group) in groups.iter().enumerate() {
        if !group.bounded() || !group.valid() || !ids.insert(&group.name) {
            return Err(io::Error::other(format!(
                "invalid or duplicate Arch Security Tracker record at position {}",
                i + 1
            )));
        }
        pairs = pairs.saturating_add(group.packages.len().saturating_mul(group.issues.len()));
        if pairs > PAIR_LIMIT {
            return Err(io::Error::other(format!(
                "Arch Security Tracker feed exceeds the limit of {PAIR_LIMIT} package-CVE pairs"
            )));
        }
    }
    Ok(groups)
}
