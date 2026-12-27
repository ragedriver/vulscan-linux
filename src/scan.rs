use std::collections::{BTreeMap, HashMap};

use amivuln_version::pacman_vercmp;

use crate::arch::{Finding, Group, Status};
use crate::upstream::{self, Advisory, Assessment, Range};

#[cfg(test)]
mod tests;

pub struct Scan<'a> {
    pub packages: Vec<Package<'a>>,
    pub curl_available: bool,
    pub bundled_checks: usize,
    pub curl_checks: usize,
    pub ruled_out: usize,
}

pub struct Package<'a> {
    pub name: &'a str,
    pub version: &'a str,
    pub arch: bool,
    pub upstream: bool,
    pub unparsed: bool,
    pub ruled_out: usize,
    pub matches: Vec<Detail<'a>>,
    pub review: Vec<Detail<'a>>,
}

pub struct Detail<'a> {
    pub reason: Reason<'a>,
    pub issues: Vec<&'a str>,
}

pub enum Reason<'a> {
    Arch(&'a Group),
    Upstream(&'a Advisory, &'a Range),
    Inconclusive(&'a Group),
    Conflict(&'a Group, &'a Advisory),
    ArchConflict(&'a Group, &'a Group),
    UpstreamConflict(&'a Advisory, &'a Advisory),
    UnknownStart(&'a Advisory),
}

#[derive(Default)]
struct Sources<'a> {
    arch: Vec<&'a Group>,
    bundled: Vec<&'a Advisory>,
    curl: Vec<&'a Advisory>,
}

#[derive(Default)]
struct Evidence<'a> {
    tracked: bool,
    affected: Option<&'a Group>,
    excluded: Option<&'a Group>,
    possible: Option<&'a Group>,
    inside: Option<(&'a Advisory, &'a Range)>,
    outside: Option<&'a Advisory>,
    unknown: Option<&'a Advisory>,
}

impl<'a> Evidence<'a> {
    fn add_arch(&mut self, group: &'a Group, finding: Finding) {
        self.tracked = true;
        match finding {
            Finding::Earlier => {}
            Finding::Possible => self.possible = Some(group),
            Finding::Affected => {
                // Check the earliest applicable positive against the latest known fix.
                if self
                    .affected
                    .is_none_or(|old| pacman_vercmp(&group.affected, &old.affected).is_lt())
                {
                    self.affected = Some(group);
                }
            }
            Finding::Excluded => {
                if self.excluded.is_none_or(|old| {
                    group.status == Status::NotAffected
                        || (old.status != Status::NotAffected
                            && pacman_vercmp(
                                group.fixed.as_deref().unwrap_or_default(),
                                old.fixed.as_deref().unwrap_or_default(),
                            )
                            .is_gt())
                }) {
                    self.excluded = Some(group);
                }
            }
        }
    }

    fn add_upstream(&mut self, a: &'a Advisory, assessment: Assessment<'a>) {
        match assessment {
            Assessment::Inside(r) => self.inside = Some((a, r)),
            Assessment::Outside => self.outside = Some(a),
            Assessment::Unknown => self.unknown = Some(a),
        }
    }

    fn resolve(self, ruled_out: &mut usize) -> Option<Reason<'a>> {
        // Explicit distro exclusions and pkgrel backports trump upstream.
        // A later affected build can be a regression after an earlier fix.
        if let Some(excluded) = self.excluded {
            let current = self.affected?;
            if excluded.status == Status::NotAffected
                || excluded
                    .fixed
                    .as_ref()
                    .is_none_or(|v| pacman_vercmp(v, &current.affected).is_gt())
            {
                return Some(Reason::ArchConflict(current, excluded));
            }
        }
        if let (Some((inside, _)), Some(outside)) = (self.inside, self.outside) {
            return Some(Reason::UpstreamConflict(inside, outside));
        }
        if let Some(g) = self.affected {
            return Some(match self.outside {
                Some(a) => Reason::Conflict(g, a),
                None => Reason::Arch(g),
            });
        }
        // A vendor can establish a range earlier than Arch's observed build.
        if let Some((a, r)) = self.inside {
            return Some(Reason::Upstream(a, r));
        }
        if self.outside.is_some() {
            *ruled_out += usize::from(self.possible.is_some());
            return None;
        }
        self.possible
            .map(Reason::Inconclusive)
            .or_else(|| self.unknown.map(Reason::UnknownStart))
    }
}

pub fn scan<'a>(
    packages: &BTreeMap<&'a str, &'a str>,
    groups: &'a [Group],
    bundled: &'a [Advisory],
    curl: &'a [Advisory],
) -> Scan<'a> {
    let mut index: HashMap<&str, Sources> = HashMap::new();
    for g in groups {
        for p in &g.packages {
            index.entry(p).or_default().arch.push(g);
        }
    }
    for a in bundled {
        for p in &a.packages {
            index.entry(p).or_default().bundled.push(a);
        }
    }
    for a in curl {
        for p in &a.packages {
            index.entry(p).or_default().curl.push(a);
        }
    }
    let mut scan = Scan {
        packages: Vec::with_capacity(packages.len()),
        curl_available: !curl.is_empty(),
        bundled_checks: 0,
        curl_checks: 0,
        ruled_out: 0,
    };
    for (&name, &version) in packages {
        let sources = index.remove(name).unwrap_or_default();
        let upstream = !sources.bundled.is_empty() || !sources.curl.is_empty();
        let mut pkg = Package {
            name,
            version,
            arch: !sources.arch.is_empty(),
            upstream,
            unparsed: false,
            ruled_out: 0,
            matches: vec![],
            review: vec![],
        };

        // Resolve each CVE separately. A multi-issue AVG may include a mix of
        // ruled-out, actionable and still-inconclusive issues.
        let mut issues: BTreeMap<&str, Evidence> = BTreeMap::new();
        for group in sources.arch {
            let finding = group.finding(version);
            for id in &group.issues {
                issues.entry(id).or_default().add_arch(group, finding);
            }
        }
        if upstream {
            if let Some(release) = upstream::release(name, version) {
                for (records, checks) in [
                    (sources.bundled, &mut scan.bundled_checks),
                    (sources.curl, &mut scan.curl_checks),
                ] {
                    for a in records {
                        for id in &a.issues {
                            let issue = issues.entry(id).or_default();
                            if issue.tracked {
                                *checks += 1;
                            }
                            issue.add_upstream(a, a.assess(name, &release));
                        }
                    }
                }
            } else {
                pkg.unparsed = true;
            }
        }

        // Reunite issues that share the same source and disposition for display.
        let mut details = BTreeMap::new();
        for (id, evidence) in issues {
            let Some(reason) = evidence.resolve(&mut pkg.ruled_out) else {
                continue;
            };
            let key = match &reason {
                Reason::Arch(g) => (0, g.name.as_str(), ""),
                Reason::Upstream(a, _) => (1, a.issues[0].as_str(), ""),
                Reason::Inconclusive(g) => (2, g.name.as_str(), ""),
                Reason::Conflict(g, a) => (3, g.name.as_str(), a.issues[0].as_str()),
                Reason::ArchConflict(g, other) => (4, g.name.as_str(), other.name.as_str()),
                Reason::UpstreamConflict(a, b) => (5, a.issues[0].as_str(), b.issues[0].as_str()),
                Reason::UnknownStart(a) => (6, a.issues[0].as_str(), ""),
            };
            details
                .entry(key)
                .or_insert_with(|| Detail {
                    reason,
                    issues: vec![],
                })
                .issues
                .push(id);
        }
        for detail in details.into_values() {
            match detail.reason {
                Reason::Arch(_) | Reason::Upstream(..) => pkg.matches.push(detail),
                _ => pkg.review.push(detail),
            }
        }
        scan.ruled_out += pkg.ruled_out;
        scan.packages.push(pkg);
    }
    scan
}
