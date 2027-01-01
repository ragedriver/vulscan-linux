use std::collections::{BTreeMap, HashMap};

use crate::distro::Profile;
use crate::inventory::{Compare, Installed, Origin, Packages};
use crate::kernel::{Exposure, Feed, Release};
use crate::reviewed::Fix;
use crate::tracker::{Finding, Group, Status};
use crate::upstream::{self, Advisory, Assessment, Range};

#[cfg(test)]
mod tests;

pub struct Scan<'a> {
    pub profile: &'a Profile,
    pub packages: Vec<Package<'a>>,
    pub curl_available: bool,
    pub bundled_checks: usize,
    pub curl_checks: usize,
    pub kernel: Option<&'a Feed<'a>>,
    pub kernel_checks: usize,
    pub ruled_out: usize,
}

pub struct Package<'a> {
    pub name: &'a str,
    pub version: &'a str,
    pub origin: Origin<'a>,
    pub fixed: Vec<&'a Fix>,
    pub tracked: bool,
    pub upstream: bool,
    pub unparsed: bool,
    pub beyond_kernel_data: bool,
    pub ruled_out: usize,
    pub matches: Vec<Detail<'a>>,
    pub review: Vec<Detail<'a>>,
}

pub struct Detail<'a> {
    pub reason: Reason<'a>,
    pub issues: Vec<&'a str>,
}

pub enum Reason<'a> {
    Distribution(&'a Group),
    Reviewed(&'a Fix),
    Upstream(&'a Advisory, &'a Range),
    Kernel(&'a Feed<'a>, Release),
    KernelOpen(&'a Feed<'a>),
    Inconclusive(&'a Group),
    Conflict(&'a Group, Outside<'a>),
    Excluded(&'a Group, Inside<'a>),
    TrackerConflict(&'a Group, &'a Group),
    UpstreamConflict(&'a Advisory, &'a Advisory),
    UnknownStart(&'a Advisory),
}

// The source whose complete ranges exclude the installed release.
#[derive(Clone, Copy)]
pub enum Outside<'a> {
    Advisory(&'a Advisory),
    Kernel(&'a str),
}

// The source whose bounded range includes the installed release.
#[derive(Clone, Copy)]
pub enum Inside<'a> {
    Advisory(&'a Advisory, &'a Range),
    Kernel(&'a str),
}

#[derive(Default)]
struct Sources<'a> {
    tracker: Vec<&'a Group>,
    fixes: Vec<&'a Fix>,
    bundled: Vec<&'a Advisory>,
    curl: Vec<&'a Advisory>,
}

#[derive(Default)]
struct Evidence<'a> {
    tracked: bool,
    reviewed: Option<&'a Fix>,
    affected: Option<&'a Group>,
    excluded: Option<&'a Group>,
    possible: Option<&'a Group>,
    inside: Option<(&'a Advisory, &'a Range)>,
    outside: Option<&'a Advisory>,
    unknown: Option<&'a Advisory>,
    kernel: Option<KernelEvidence<'a>>,
}

enum KernelEvidence<'a> {
    Inside(&'a Feed<'a>, Release, &'a str),
    Open(&'a Feed<'a>),
    Outside(&'a str),
}

impl<'a> Evidence<'a> {
    fn add_tracker(&mut self, group: &'a Group, finding: Finding, compare: Compare) {
        self.tracked = true;
        match finding {
            Finding::Earlier => {}
            Finding::Possible => {
                // Keep the latest affected build in any feed order. A version
                // without a pkgrel equals all of its builds, so compare the text
                // before the name.
                if self.possible.is_none_or(|old| {
                    compare(&group.affected, &old.affected)
                        .then_with(|| group.affected.cmp(&old.affected))
                        .then_with(|| group.name.cmp(&old.name))
                        .is_gt()
                }) {
                    self.possible = Some(group);
                }
            }
            Finding::Affected => {
                // Check the earliest applicable positive against the latest known fix.
                if self
                    .affected
                    .is_none_or(|old| compare(&group.affected, &old.affected).is_lt())
                {
                    self.affected = Some(group);
                }
            }
            Finding::Excluded => {
                if self.excluded.is_none_or(|old| {
                    group.status == Status::NotAffected
                        || (old.status != Status::NotAffected
                            && compare(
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

    // The kernel team's records list affected ranges on every branch, so they
    // replace a manually reviewed bound for the same CVE.
    fn add_kernel(&mut self, evidence: KernelEvidence<'a>) {
        (self.inside, self.outside, self.unknown) = (None, None, None);
        self.kernel = Some(evidence);
    }

    fn resolve(self, ruled_out: &mut usize, compare: Compare) -> Option<Reason<'a>> {
        if let Some(fix) = self.reviewed {
            return Some(Reason::Reviewed(fix));
        }
        // Explicit distro exclusions and pkgrel backports stop an upstream match
        // from being actionable.
        // A later affected build can be a regression after an earlier fix, even
        // if the tracker can't confirm that it affects the installed build.
        if let Some(excluded) = self.excluded {
            let current = self.affected.or(self.possible);
            if excluded.status == Status::NotAffected
                || excluded.fixed.as_ref().is_none_or(|v| {
                    current.is_none_or(|current| compare(v, &current.affected).is_gt())
                })
            {
                if let Some(current) = self.affected {
                    return Some(Reason::TrackerConflict(current, excluded));
                }
                // The tracker knows only the distribution's own build, and this
                // package may come from elsewhere. Keep an upstream match visible.
                let inside = match (self.inside, self.outside, self.kernel) {
                    (Some((a, r)), None, _) => Inside::Advisory(a, r),
                    (_, _, Some(KernelEvidence::Inside(_, _, id))) => Inside::Kernel(id),
                    _ => return None,
                };
                return Some(Reason::Excluded(excluded, inside));
            }
        }
        if let (Some((inside, _)), Some(outside)) = (self.inside, self.outside) {
            return Some(Reason::UpstreamConflict(inside, outside));
        }
        let outside = match self.kernel {
            Some(KernelEvidence::Outside(id)) => Some(Outside::Kernel(id)),
            _ => self.outside.map(Outside::Advisory),
        };
        if let Some(g) = self.affected {
            return Some(match outside {
                Some(source) => Reason::Conflict(g, source),
                None => Reason::Distribution(g),
            });
        }
        // A vendor can establish a range earlier than the tracked build.
        if let Some((a, r)) = self.inside {
            return Some(Reason::Upstream(a, r));
        }
        if let Some(KernelEvidence::Inside(feed, release, _)) = self.kernel {
            return Some(Reason::Kernel(feed, release));
        }
        if outside.is_some() {
            *ruled_out += usize::from(self.possible.is_some());
            return None;
        }
        // A kernel range without a later fix is no more conclusive than a tracker
        // entry without one, so keep the distribution's own advisory if it exists.
        self.possible
            .map(Reason::Inconclusive)
            .or(match self.kernel {
                Some(KernelEvidence::Open(feed)) => Some(Reason::KernelOpen(feed)),
                _ => None,
            })
            .or_else(|| self.unknown.map(Reason::UnknownStart))
    }
}

pub fn scan<'a>(
    profile: &'a Profile,
    packages: &Packages<'a>,
    groups: &'a [Group],
    fixes: &'a [Fix],
    bundled: &'a [Advisory],
    curl: &'a [Advisory],
    kernel: Option<&'a Feed<'a>>,
) -> Scan<'a> {
    let compare = profile.inventory.compare;
    // Unselected sources must not contribute evidence, even if a caller has
    // already loaded them. A tracker exclusion could demote an upstream match.
    let groups = if profile.tracker.is_some() {
        groups
    } else {
        &[]
    };
    let bundled = if profile.bundled { bundled } else { &[] };
    let curl = if profile.curl { curl } else { &[] };
    let kernel = kernel.filter(|_| !profile.kernels.is_empty());
    let mut index: HashMap<&str, Sources> = HashMap::new();
    for g in groups {
        for p in &g.packages {
            index.entry(p).or_default().tracker.push(g);
        }
    }
    if profile.reviewed.is_some() {
        for fix in fixes {
            index.entry(&fix.package).or_default().fixes.push(fix);
        }
    }
    for a in bundled {
        for p in &a.packages {
            // The snapshot includes reviewed bounds for the mainline kernel.
            if p != "linux" || profile.supports_kernel(p) {
                index.entry(p).or_default().bundled.push(a);
            }
        }
    }
    for a in curl {
        for p in &a.packages {
            index.entry(p).or_default().curl.push(a);
        }
    }
    let mut scan = Scan {
        profile,
        packages: Vec::with_capacity(packages.len()),
        curl_available: !curl.is_empty(),
        bundled_checks: 0,
        curl_checks: 0,
        kernel,
        kernel_checks: 0,
        ruled_out: 0,
    };
    for (&name, &Installed { version, origin }) in packages {
        let sources = index.remove(name).unwrap_or_default();
        let fixes = if profile
            .reviewed
            .is_some_and(|source| (source.applies_to)(origin))
        {
            sources.fixes
        } else {
            Vec::new()
        };
        let kernel = kernel.filter(|_| profile.supports_kernel(name));
        let upstream = !sources.bundled.is_empty() || !sources.curl.is_empty() || kernel.is_some();
        let mut pkg = Package {
            name,
            version,
            origin,
            fixed: vec![],
            tracked: !sources.tracker.is_empty() || !fixes.is_empty(),
            upstream,
            unparsed: false,
            beyond_kernel_data: false,
            ruled_out: 0,
            matches: vec![],
            review: vec![],
        };

        // Resolve each CVE separately. A multi-issue group may include a mix of
        // ruled-out, actionable and still-inconclusive issues.
        let mut issues: BTreeMap<&str, Evidence> = BTreeMap::new();
        for group in sources.tracker {
            let finding = group.finding(version, compare);
            for id in &group.issues {
                issues
                    .entry(id)
                    .or_default()
                    .add_tracker(group, finding, compare);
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
                if let Some(feed) = kernel {
                    if let Some(release) = Release::parse(&release) {
                        // Data that doesn't reach the installed series can't show that it
                        // is unaffected, so it never rules out another source.
                        let covered = feed.covers(release);
                        pkg.beyond_kernel_data = feed.predates(release);
                        for r in &feed.records {
                            let evidence = match r.assess(release) {
                                Exposure::Until(_) => KernelEvidence::Inside(feed, release, r.id),
                                Exposure::Open => KernelEvidence::Open(feed),
                                Exposure::Outside if covered && issues.contains_key(r.id) => {
                                    KernelEvidence::Outside(r.id)
                                }
                                Exposure::Outside => continue,
                            };
                            let issue = issues.entry(r.id).or_default();
                            scan.kernel_checks += usize::from(issue.tracked);
                            issue.add_kernel(evidence);
                        }
                    } else {
                        pkg.unparsed = true;
                    }
                }
            } else {
                pkg.unparsed = true;
            }
        }

        // A reviewed build documents only that exact package revision.
        // Never infer that intermediate, later or repackaged versions share a fix.
        for fix in fixes {
            if version == fix.affected {
                issues.entry(&fix.cve).or_default().reviewed = Some(fix);
            } else if version == fix.fixed {
                issues.remove(fix.cve.as_str());
                pkg.fixed.push(fix);
            }
        }

        // Reunite issues that share the same source and disposition for display.
        let mut details = BTreeMap::new();
        for (id, evidence) in issues {
            let Some(reason) = evidence.resolve(&mut pkg.ruled_out, compare) else {
                continue;
            };
            let key = match &reason {
                Reason::Distribution(g) => (0, g.name.as_str(), ""),
                Reason::Reviewed(fix) => (0, fix.cve.as_str(), ""),
                Reason::Upstream(a, _) => (1, a.issues[0].as_str(), ""),
                // One entry holds all kernel matches of each kind, listed first.
                Reason::Kernel(..) => (1, "", ""),
                Reason::KernelOpen(_) => (2, "", ""),
                Reason::Inconclusive(g) => (2, g.name.as_str(), ""),
                Reason::Conflict(g, Outside::Advisory(a)) => {
                    (3, g.name.as_str(), a.issues[0].as_str())
                }
                Reason::Conflict(g, Outside::Kernel(id)) => (3, g.name.as_str(), *id),
                Reason::TrackerConflict(g, other) => (4, g.name.as_str(), other.name.as_str()),
                Reason::UpstreamConflict(a, b) => (5, a.issues[0].as_str(), b.issues[0].as_str()),
                Reason::UnknownStart(a) => (6, a.issues[0].as_str(), ""),
                Reason::Excluded(g, Inside::Advisory(a, _)) => {
                    (7, g.name.as_str(), a.issues[0].as_str())
                }
                Reason::Excluded(g, Inside::Kernel(id)) => (7, g.name.as_str(), *id),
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
                Reason::Distribution(_)
                | Reason::Reviewed(_)
                | Reason::Upstream(..)
                | Reason::Kernel(..) => pkg.matches.push(detail),
                _ => pkg.review.push(detail),
            }
        }
        scan.ruled_out += pkg.ruled_out;
        scan.packages.push(pkg);
    }
    scan
}
