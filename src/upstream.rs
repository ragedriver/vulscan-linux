use std::collections::HashSet;
use std::io;

use amivuln_version::pacman_vercmp;
use serde::Deserialize;

use crate::validate::{cve, token};

pub const CURL_URL: &str = "https://curl.se/docs/vuln.json";

#[cfg(test)]
mod tests;

#[derive(Deserialize)]
pub struct Advisory {
    pub packages: Vec<String>,
    pub issues: Vec<String>,
    pub severity: String,
    pub summary: String,
    pub source: String,
    pub ranges: Vec<Range>,
}

#[derive(Deserialize)]
pub struct Range {
    #[serde(deserialize_with = "Deserialize::deserialize")]
    pub introduced: Option<String>,
    #[serde(flatten)]
    pub end: End,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum End {
    Fixed(String),
    LastAffected(String),
}

pub enum Assessment<'a> {
    Inside(&'a Range),
    Outside,
    Unknown,
}

impl Advisory {
    pub fn assess(&self, package: &str, release: &str) -> Assessment<'_> {
        let compare = |v: &str| compare_releases(package, release, v);
        let mut result = Assessment::Outside;
        for range in &self.ranges {
            let below_end = match &range.end {
                End::Fixed(v) => compare(v).is_lt(),
                End::LastAffected(v) => !compare(v).is_gt(),
            };
            if below_end {
                match &range.introduced {
                    Some(v) if !compare(v).is_lt() => {
                        return Assessment::Inside(range);
                    }
                    // A known fix alone cannot establish which earlier builds were affected.
                    None => result = Assessment::Unknown,
                    _ => {}
                }
            }
        }
        result
    }
}

fn digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

fn numeric(s: &str) -> bool {
    s.split('.').all(digits)
}

fn openssl(package: &str) -> bool {
    let name = package.strip_prefix("lib32-").unwrap_or(package);
    name == "openssl" || name.starts_with("openssl-")
}

fn compare_releases(package: &str, a: &str, b: &str) -> std::cmp::Ordering {
    if package == "python" || package.starts_with("python-") {
        // PEP 440 zero-pads numeric release components (1.2 == 1.2.0).
        fn trim(mut s: &str) -> &str {
            while let Some((head, tail)) = s.rsplit_once('.') {
                if !tail.bytes().all(|b| b == b'0') {
                    break;
                }
                s = head;
            }
            s
        }
        pacman_vercmp(trim(a), trim(b))
    } else {
        pacman_vercmp(a, b)
    }
}

// Arch compares an undotted alpha suffix as a prerelease. Old OpenSSL letter
// patches instead follow the plain release, so use Arch's dotted spelling.
fn normalize(version: &str, ssl: bool) -> Option<String> {
    if numeric(version) {
        return Some(version.into());
    }
    if ssl && version.starts_with("1.") {
        let i = version.find(|c: char| c.is_ascii_lowercase())?;
        let base = version[..i].strip_suffix('.').unwrap_or(&version[..i]);
        let suffix = &version[i..];
        if numeric(base)
            && base.split('.').count() == 3
            && suffix.len() <= 2
            && suffix.bytes().all(|b| b.is_ascii_lowercase())
            && (suffix.len() == 1 || suffix.starts_with('z'))
        {
            return Some(format!("{base}.{suffix}"));
        }
    }
    None
}

// Only well-understood release numbers can rule out a tracker match.
// In particular, never strip a VCS suffix or a prerelease tag.
pub fn release(package: &str, version: &str) -> Option<String> {
    let v = match version.split_once(':') {
        Some((epoch, v)) if digits(epoch) => v,
        Some(_) => return None,
        None => version,
    };
    let v = match v.rsplit_once('-') {
        Some((v, rel)) if numeric(rel) => v,
        Some(_) => return None,
        None => v,
    };
    if !matches!(package, "linux" | "linux-lts") && crate::cachyos::KERNELS.contains(&package) {
        // Only the stable numeric release in the PKGBUILD identifies an
        // upstream base version. Never strip a build suffix or guess a branch.
        return (numeric(v) && matches!(v.split('.').count(), 2 | 3)).then(|| v.to_owned());
    }
    if package == "linux"
        && let Some((base, arch)) = v.rsplit_once(".arch")
    {
        return (numeric(base) && matches!(base.split('.').count(), 2 | 3) && digits(arch))
            .then(|| base.to_owned());
    }
    normalize(v, openssl(package))
}

fn invalid() -> io::Error {
    io::Error::other("invalid upstream advisory data")
}

fn validate(records: &[Advisory]) -> io::Result<()> {
    let mut keys = HashSet::new();
    if records.is_empty() {
        return Err(invalid());
    }
    for a in records {
        if a.packages.is_empty()
            || a.issues.is_empty()
            || a.ranges.is_empty()
            || !a.source.starts_with("https://")
            || !token(&a.source)
            || !token(&a.severity)
            || a.summary.trim().is_empty()
            || !a.summary.bytes().all(|b| b == b' ' || b.is_ascii_graphic())
            || a.packages
                .iter()
                .any(|p| !token(p) || a.issues.iter().any(|id| !cve(id) || !keys.insert((p, id))))
        {
            return Err(invalid());
        }
    }
    Ok(())
}

pub fn bundled() -> io::Result<Vec<Advisory>> {
    let mut records: Vec<Advisory> =
        serde_json::from_str(include_str!("../data/upstream.json")).map_err(io::Error::other)?;
    validate(&records)?;
    for a in &mut records {
        let ssl = a.packages.iter().all(|p| openssl(p));
        for r in &mut a.ranges {
            let end = match &mut r.end {
                End::Fixed(v) | End::LastAffected(v) => v,
            };
            let bad_range =
                || io::Error::other(format!("invalid bundled range for {}", a.issues[0]));
            *end = normalize(end, ssl).ok_or_else(bad_range)?;
            if let Some(start) = &mut r.introduced {
                *start = normalize(start, ssl).ok_or_else(bad_range)?;
                let order = compare_releases(&a.packages[0], start, end);
                if order.is_gt() || (order.is_eq() && matches!(r.end, End::Fixed(_))) {
                    return Err(bad_range());
                }
            }
        }
    }
    Ok(records)
}

// Parse only the fields used from curl's OSV feed. Git commit ranges and
// prose details aren't needed to compare a pacman release number.
#[derive(Deserialize)]
struct CurlRecord {
    aliases: Vec<String>,
    summary: String,
    database_specific: Details,
    affected: Vec<Affected>,
    withdrawn: Option<String>,
}

#[derive(Deserialize)]
struct Details {
    package: String,
    affects: String,
    severity: String,
}

#[derive(Deserialize)]
struct Affected {
    ranges: Vec<OsvRange>,
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "UPPERCASE")]
enum OsvRange {
    Semver { events: Vec<Event> },
    Git,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Event {
    Introduced(String),
    Fixed(String),
}

pub fn curl(raw: &[u8]) -> io::Result<Vec<Advisory>> {
    let rows: Vec<CurlRecord> = serde_json::from_slice(raw).map_err(|_| invalid())?;
    let mut records = Vec::new();
    for row in rows {
        if row.withdrawn.is_some() {
            continue;
        }
        let info = row.database_specific;
        let mut ids = row.aliases.into_iter().filter(|id| id.starts_with("CVE-"));
        let Some(id) = ids.next() else {
            return Err(invalid());
        };
        if info.package != "curl" || !cve(&id) || ids.next().is_some() {
            return Err(invalid());
        }
        // Arch's main curl package ships both /usr/bin/curl and libcurl.so.
        // Compatibility and multilib packages only provide the library.
        let mut packages = vec!["curl".to_owned()];
        match info.affects.as_str() {
            "lib" | "both" => packages.extend(
                [
                    "lib32-curl",
                    "libcurl-compat",
                    "libcurl-gnutls",
                    "lib32-libcurl-compat",
                    "lib32-libcurl-gnutls",
                ]
                .map(String::from),
            ),
            "tool" => {}
            _ => return Err(invalid()),
        }
        let mut ranges = Vec::new();
        for r in row.affected.into_iter().flat_map(|a| a.ranges) {
            let OsvRange::Semver { events } = r else {
                continue;
            };
            for pair in events.chunks(2) {
                let [Event::Introduced(start), Event::Fixed(end)] = pair else {
                    return Err(invalid());
                };
                if !numeric(start) || !numeric(end) || pacman_vercmp(start, end).is_gt() {
                    return Err(invalid());
                }
                // curl includes zero-length intervals for some maintenance branches.
                if start != end {
                    ranges.push(Range {
                        introduced: Some(start.clone()),
                        end: End::Fixed(end.clone()),
                    });
                }
            }
        }
        records.push(Advisory {
            source: format!("https://curl.se/docs/{id}.html"),
            packages,
            issues: vec![id],
            summary: row.summary,
            severity: info.severity,
            ranges,
        });
    }
    validate(&records)?;
    Ok(records)
}
