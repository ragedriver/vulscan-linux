use std::{fmt, io};

use crate::arch::cve;

#[cfg(test)]
mod tests;

const DATA: &str = include_str!("../data/kernel.txt");

// Numeric order with missing components as zero, so the 7.3 package equals 7.3.0.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Release([u16; 4]);

impl Release {
    pub fn parse(s: &str) -> Option<Self> {
        let mut parts = [0; 4];
        for (i, part) in s.split('.').enumerate() {
            if !part.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            *parts.get_mut(i)? = part.parse().ok()?;
        }
        Some(Self(parts))
    }

    pub fn series(self) -> Self {
        Self([self.0[0], self.0[1], 0, 0])
    }

    fn point(self) -> bool {
        self != self.series()
    }
}

impl fmt::Display for Release {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let [major, minor, patch, sub] = self.0;
        write!(f, "{major}.{minor}")?;
        if patch > 0 || sub > 0 {
            write!(f, ".{patch}")?;
        }
        if sub > 0 {
            write!(f, ".{sub}")?;
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
    Unknown,
}

pub enum Exposure {
    // Affected until this later release.
    Until(Release),
    // Affected with no later fix recorded.
    Open,
    Outside,
}

pub struct Record<'a> {
    pub id: &'a str,
    pub severity: Severity,
    // Affected releases in ascending order. An end is exclusive.
    ranges: Vec<(Release, Option<Release>)>,
}

impl Record<'_> {
    pub fn assess(&self, release: Release) -> Exposure {
        for (start, end) in &self.ranges {
            match end {
                _ if release < *start => break,
                Some(end) if release < *end => return Exposure::Until(*end),
                Some(_) => {}
                None => return Exposure::Open,
            }
        }
        Exposure::Outside
    }
}

pub struct Feed<'a> {
    pub date: &'a str,
    pub records: Vec<Record<'a>>,
    // The newest listed fix, and the newest series with a fix in a point release.
    // A mainline fix can be listed before that release is out.
    newest: Release,
    newest_series: Release,
}

pub struct Fixes {
    // The first later release clear of every record with a fix, and how many
    // records are affected there with no later fix recorded.
    pub clear: Release,
    pub open: usize,
    // How many records list a fix in the installed series, and the first
    // release in that series clear of those records.
    pub in_series: usize,
    pub series_clear: Option<Release>,
}

impl Feed<'_> {
    // Later releases may have fixes, or flaws, that these records predate.
    pub fn covers(&self, release: Release) -> bool {
        release <= self.newest || release.series() <= self.newest_series
    }

    // Whether the installed release came out after the last one listed for its
    // series. Older flaws can still be ruled out, but newer ones may be missing.
    pub fn predates(&self, release: Release) -> bool {
        let series = release.series();
        let ends = self.records.iter().flat_map(|r| &r.ranges);
        let latest = ends
            .filter_map(|(_, end)| *end)
            .filter(|end| end.series() == series)
            .max();
        series > self.newest_series || latest.is_some_and(|latest| release > latest)
    }

    // Orders records by severity, then by newest CVE.
    pub fn select(&self, issues: &[&str]) -> Vec<&Record<'_>> {
        let mut records: Vec<_> = issues
            .iter()
            .filter_map(|id| self.records.binary_search_by_key(id, |r| r.id).ok())
            .map(|i| &self.records[i])
            .collect();
        records.sort_by_key(|r| (r.severity, std::cmp::Reverse(number(r.id))));
        records
    }
}

// A fix on one branch can still precede another record's fix, and moving to a
// newer series can enter a later range of a record that was already cleared.
// An open range never ends, so no later release can clear that record.
fn clear(records: &[&Record], mut release: Release) -> (Release, usize) {
    loop {
        let (mut next, mut open) = (release, 0);
        for r in records {
            match r.assess(release) {
                Exposure::Until(end) => next = next.max(end),
                Exposure::Open => open += 1,
                Exposure::Outside => {}
            }
        }
        if next == release {
            return (release, open);
        }
        release = next;
    }
}

pub fn fixes(records: &[&Record], release: Release) -> Fixes {
    let series = release.series();
    let in_series: Vec<_> = records
        .iter()
        .copied()
        .filter(|r| matches!(r.assess(release), Exposure::Until(end) if end.series() == series))
        .collect();
    let (clear_release, open) = clear(records, release);
    let (series_clear, series_open) = clear(&in_series, release);
    Fixes {
        clear: clear_release,
        open,
        in_series: in_series.len(),
        series_clear: (series_open == 0 && series_clear.series() == series).then_some(series_clear),
    }
}

// CVE numbers vary in length, so compare the year and number separately.
fn number(id: &str) -> (&str, usize, &str) {
    let (year, n) = id[4..].split_at(4);
    (year, n.len(), n)
}

pub fn supported(package: &str) -> bool {
    matches!(package, "linux" | "linux-lts")
}

pub fn bundled() -> io::Result<Feed<'static>> {
    parse(DATA)
}

// Each line holds a CVE, a severity initial and its affected release ranges.
// A range without an end has no later fix recorded.
pub fn parse(text: &str) -> io::Result<Feed<'_>> {
    let (header, rows) = text.split_once('\n').unwrap_or_default();
    let date = header
        .strip_prefix("# ")
        .filter(|d| d.len() == 10 && d.bytes().all(|b| b == b'-' || b.is_ascii_digit()));
    let date = date.ok_or_else(|| io::Error::other("invalid bundled kernel data header"))?;
    let mut records: Vec<Record> = Vec::new();
    for (i, line) in rows.lines().enumerate() {
        let record = record(line)
            .filter(|r| records.last().is_none_or(|last| last.id < r.id))
            .ok_or_else(|| {
                io::Error::other(format!("invalid bundled kernel data on line {}", i + 2))
            })?;
        records.push(record);
    }
    let fixes = || {
        let ranges = records.iter().flat_map(|r| &r.ranges);
        ranges.filter_map(|(_, end)| *end)
    };
    let (Some(newest), Some(point)) = (fixes().max(), fixes().filter(|r| r.point()).max()) else {
        return Err(io::Error::other("incomplete bundled kernel data"));
    };
    Ok(Feed {
        date,
        newest,
        newest_series: point.series(),
        records,
    })
}

fn record(line: &str) -> Option<Record<'_>> {
    let mut fields = line.split(' ');
    let id = fields.next().filter(|id| cve(id))?;
    let severity = match fields.next()? {
        "C" => Severity::Critical,
        "H" => Severity::High,
        "M" => Severity::Medium,
        "L" => Severity::Low,
        "U" => Severity::Unknown,
        _ => return None,
    };
    let mut ranges: Vec<(Release, Option<Release>)> = Vec::new();
    for range in fields {
        let (start, end) = range.split_once('-')?;
        let start = Release::parse(start)?;
        let end = match end {
            "" => None,
            end => Some(Release::parse(end).filter(|end| start < *end)?),
        };
        // Only the last range may be open, and ranges never touch.
        if ranges
            .last()
            .is_some_and(|(_, last)| last.is_none_or(|last| last >= start))
        {
            return None;
        }
        ranges.push((start, end));
    }
    (!ranges.is_empty()).then_some(Record {
        id,
        severity,
        ranges,
    })
}
