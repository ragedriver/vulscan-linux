use std::collections::HashSet;
use std::io::{self, Write};

use crate::kernel::{self, Feed, Release, Severity};
use crate::scan::{Detail, Outside, Package, Reason, Scan};
use crate::upstream::End;

const SNAPSHOT: &str = include_str!("../data/snapshot-date.txt");
const KERNEL_IDS_SHOWN: usize = 12;

fn count(n: usize, noun: &str) -> String {
    let suffix = if n == 1 { "" } else { "s" };
    format!("{n} {noun}{suffix}")
}

fn title(
    out: &mut impl Write,
    label: &str,
    severity: &str,
    summary: &str,
    color: bool,
) -> io::Result<()> {
    let code = match severity {
        "Critical" => "1;91",
        "High" => "31",
        "Medium" => "33",
        "Low" => "36",
        _ => "90",
    };
    if color {
        writeln!(out, "  [{label}] \x1b[{code}m{severity}\x1b[0m | {summary}")
    } else {
        writeln!(out, "  [{label}] {severity} | {summary}")
    }
}

fn ids(out: &mut impl Write, ids: &[&str]) -> io::Result<()> {
    for ids in ids.chunks(4) {
        writeln!(out, "    {}", ids.join("  "))?;
    }
    Ok(())
}

// Thousands of kernel CVEs can match one release, so summarize them together.
// Without an installed release, the matches have no later fix recorded.
fn kernel_detail(
    out: &mut impl Write,
    feed: &Feed,
    release: Option<Release>,
    issues: &[&str],
    color: bool,
) -> io::Result<()> {
    let records = feed.select(issues);
    let total = records.len();
    let highest = records.first().map_or(Severity::Unknown, |r| r.severity);
    let label = if release.is_some() {
        "Kernel match"
    } else {
        "Inconclusive"
    };
    let summary = count(total, "upstream kernel CVE");
    title(out, label, &format!("{highest:?}"), &summary, color)?;
    writeln!(
        out,
        "    https://git.kernel.org/pub/scm/linux/security/vulns.git"
    )?;
    let breakdown: Vec<_> = records
        .chunk_by(|a, b| a.severity == b.severity)
        .map(|group| format!("{} {:?}", group.len(), group[0].severity))
        .collect();
    writeln!(out, "    Severity: {}", breakdown.join(", "))?;
    if let Some(release) = release {
        let fixes = kernel::fixes(&records, release);
        let clear = fixes.clear;
        if fixes.open == 0 {
            writeln!(out, "    First release clear of all listed CVEs: {clear}")?;
        } else {
            writeln!(
                out,
                "    No release clears every listed CVE. {clear} clears all but {}",
                fixes.open
            )?;
        }
        if fixes.in_series == 0 {
            let series = release.series();
            writeln!(out, "    No fix is listed in the {series} series")?;
        } else if let Some(v) = fixes.series_clear
            && fixes.in_series < total
        {
            writeln!(
                out,
                "    Same release series: {v} clears {}, {} without a listed fix",
                fixes.in_series,
                total - fixes.in_series
            )?;
        }
    } else {
        writeln!(out, "    Affected, with no later fix recorded")?;
    }
    writeln!(
        out,
        "    Matches may involve drivers or features you don't use."
    )?;
    writeln!(out, "    The running kernel may differ until you reboot.")?;
    let shown: Vec<_> = records
        .iter()
        .take(KERNEL_IDS_SHOWN)
        .map(|r| r.id)
        .collect();
    ids(out, &shown)?;
    if total > shown.len() {
        writeln!(out, "    and {} more", total - shown.len())?;
    }
    Ok(())
}

fn detail(out: &mut impl Write, d: &Detail, color: bool) -> io::Result<()> {
    match d.reason {
        Reason::Upstream(a, r) => {
            title(out, "Upstream match", &a.severity, &a.summary, color)?;
            writeln!(out, "    {}", a.source)?;
            if let Some(start) = r.introduced.as_deref().filter(|v| *v != "0") {
                write!(out, "    Upstream range from {start} | ")?;
            } else {
                write!(out, "    Upstream: ")?;
            }
            match &r.end {
                End::Fixed(v) => writeln!(out, "fixed in {v}")?,
                End::LastAffected(v) => writeln!(out, "last affected {v}")?,
            }
        }
        Reason::Kernel(feed, release) => {
            return kernel_detail(out, feed, Some(release), &d.issues, color);
        }
        Reason::KernelOpen(feed) => {
            return kernel_detail(out, feed, None, &d.issues, color);
        }
        Reason::UnknownStart(a) => {
            title(out, "Inconclusive", &a.severity, &a.summary, color)?;
            writeln!(out, "    First affected version unknown")?;
            writeln!(out, "    {}", a.source)?;
        }
        Reason::UpstreamConflict(a, b) => {
            title(out, "Conflicting sources", &a.severity, &a.summary, color)?;
            writeln!(out, "    Inside range: {}", a.source)?;
            writeln!(out, "    Outside range: {}", b.source)?;
        }
        Reason::Arch(g)
        | Reason::Inconclusive(g)
        | Reason::Conflict(g, _)
        | Reason::ArchConflict(g, _) => {
            let label = match d.reason {
                Reason::Arch(_) => "Arch affected",
                Reason::Conflict(..) | Reason::ArchConflict(..) => "Conflicting sources",
                _ => "Inconclusive",
            };
            title(out, label, &g.severity, &g.kind, color)?;
            writeln!(out, "    https://security.archlinux.org/{}", g.name)?;
            write!(
                out,
                "    Tracker: {:?} | affected {} | ",
                g.status, g.affected
            )?;
            match &g.fixed {
                Some(version) => writeln!(out, "fixed in {version}")?,
                None => writeln!(out, "no fix recorded")?,
            }
            match d.reason {
                Reason::Conflict(_, Outside::Advisory(a)) => {
                    writeln!(out, "    Outside upstream range: {}", a.source)?;
                }
                Reason::Conflict(_, Outside::Kernel(id)) => writeln!(
                    out,
                    "    Outside upstream range: https://www.cve.org/CVERecord?id={id}"
                )?,
                _ => {}
            }
            if let Reason::ArchConflict(_, other) = d.reason {
                writeln!(
                    out,
                    "    Excluded by https://security.archlinux.org/{}",
                    other.name
                )?;
            }
        }
    }
    ids(out, &d.issues)
}

fn package_row(
    out: &mut impl Write,
    p: &Package,
    only: bool,
    color: bool,
    widths: (usize, usize),
) -> io::Result<()> {
    let (n, v) = widths;
    write!(out, "{:<n$}  {:<v$}  ", p.name, p.version)?;
    if !p.matches.is_empty() {
        writeln!(out, "{} actionable", p.matches.len())?;
    } else if !p.review.is_empty() {
        writeln!(out, "{} inconclusive", p.review.len())?;
    } else if !p.arch && !p.upstream {
        writeln!(out, "no source entry")?;
    } else if p.unparsed {
        writeln!(out, "upstream not checked")?;
    } else if p.beyond_kernel_data {
        writeln!(out, "newer than kernel data")?;
    } else if p.ruled_out > 0 {
        writeln!(out, "{} ruled out", count(p.ruled_out, "CVE"))?;
    } else {
        writeln!(out, "no matching advisory")?;
    }
    if p.ruled_out > 0 && (!p.matches.is_empty() || !p.review.is_empty()) && !only {
        writeln!(
            out,
            "  {} ruled out by upstream ranges",
            count(p.ruled_out, "CVE")
        )?;
    }
    for d in &p.matches {
        detail(out, d, color)?;
    }
    if !only && !p.review.is_empty() {
        if !p.matches.is_empty() {
            writeln!(out, "  Inconclusive advisories for this package")?;
        }
        for d in &p.review {
            detail(out, d, color)?;
        }
    }
    Ok(())
}

pub fn write(out: &mut impl Write, scan: &Scan, only: bool, color: bool) -> io::Result<()> {
    let packages = &scan.packages;
    let total = packages.len();
    let mut unmatched = Vec::new();
    let mut review = Vec::new();
    let mut matches = Vec::new();
    let mut actionable_ids = HashSet::new();
    let mut review_ids = HashSet::new();
    let mut review_packages = 0;
    let mut arch_entries = 0;
    let mut combined = 0;
    let mut unparsed = 0;
    let mut arch_count = 0;
    let mut upstream_count = 0;
    let mut widths = ("PACKAGE".len(), "VERSION".len());
    for p in packages {
        arch_entries += usize::from(p.arch);
        combined += usize::from(p.arch || p.upstream);
        unparsed += usize::from(p.unparsed);
        if !p.review.is_empty() {
            review_packages += 1;
        }
        for d in &p.matches {
            if matches!(d.reason, Reason::Arch(_)) {
                arch_count += d.issues.len();
            } else {
                upstream_count += d.issues.len();
            }
            actionable_ids.extend(d.issues.iter().copied());
        }
        for d in &p.review {
            review_ids.extend(d.issues.iter().copied());
        }
        if only && p.matches.is_empty() {
            continue;
        }
        widths.0 = widths.0.max(p.name.len());
        widths.1 = widths.1.max(p.version.len());
        if !p.matches.is_empty() {
            matches.push(p);
        } else if !p.review.is_empty() {
            review.push(p);
        } else {
            unmatched.push(p);
        }
    }

    writeln!(out, "Vulscan | Arch Security Tracker + upstream advisories")?;
    writeln!(out, "Bundled advisory snapshot: {}", SNAPSHOT.trim())?;
    if let Some(feed) = scan.kernel {
        writeln!(out, "Bundled kernel CVE snapshot: {}", feed.date)?;
    }
    writeln!(
        out,
        "Coverage may be incomplete or stale. Upstream matches may have distro backports."
    )?;
    if !scan.curl_available {
        writeln!(out, "Reduced coverage: curl advisory feed unavailable.")?;
    }
    for (heading, rows) in [
        ("Inventory without matching advisories", &unmatched),
        ("Inconclusive advisories | verify before acting", &review),
        ("Actionable version matches", &matches),
    ] {
        if !rows.is_empty() {
            writeln!(out, "\n{heading}")?;
            writeln!(
                out,
                "{:<n$}  {:<v$}  RESULT",
                "PACKAGE",
                "VERSION",
                n = widths.0,
                v = widths.1
            )?;
            for p in rows {
                package_row(out, p, only, color, widths)?;
            }
        }
    }
    if matches.is_empty() {
        writeln!(
            out,
            "\nNo actionable version matches in the available data."
        )?;
    }
    let percent = |n: usize| n as f64 * 100.0 / total as f64;
    writeln!(
        out,
        "\n{} scanned | {} without entries",
        count(total, "package"),
        total - combined
    )?;
    writeln!(
        out,
        "Name coverage: Arch {arch_entries}/{total} ({:.1}%) | combined {combined}/{total} ({:.1}%)",
        percent(arch_entries),
        percent(combined)
    )?;
    writeln!(
        out,
        "Arch CVE cross-checks: {} bundled | {} curl{}\n{} inconclusive {} ruled out by upstream version ranges",
        scan.bundled_checks,
        scan.curl_checks,
        scan.kernel
            .map(|_| format!(" | {} kernel", scan.kernel_checks))
            .unwrap_or_default(),
        scan.ruled_out,
        if scan.ruled_out == 1 {
            "match"
        } else {
            "matches"
        }
    )?;
    if unparsed > 0 {
        writeln!(
            out,
            "Upstream comparison skipped for {}.",
            count(unparsed, "unrecognized package version")
        )?;
    }
    for p in packages.iter().filter(|p| p.beyond_kernel_data) {
        writeln!(
            out,
            "Kernel check incomplete: {} {} is newer than the bundled kernel data.",
            p.name, p.version
        )?;
    }
    writeln!(
        out,
        "Actionable: {} | {}\nPackage-CVE matches: {arch_count} Arch, {upstream_count} upstream",
        count(matches.len(), "package"),
        count(actionable_ids.len(), "unique CVE")
    )?;
    writeln!(
        out,
        "Inconclusive: {} | {}{}",
        count(review_packages, "package"),
        count(review_ids.len(), "unique CVE"),
        if only { " (details hidden)" } else { "" }
    )
}
