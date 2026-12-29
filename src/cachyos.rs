use std::collections::HashSet;
use std::io;

use amivuln_version::pacman_vercmp;

use crate::inventory::Origin;
use crate::reviewed::{Fix, Source};
use crate::validate::{cve, token};

pub const KERNELS: &[&str] = &[
    "linux",
    "linux-lts",
    "linux-cachyos",
    "linux-cachyos-lts",
    "linux-cachyos-gcc",
    "linux-cachyos-hardened",
];

pub const REVIEWED: Source = Source {
    load: bundled,
    // These records cover the custom PKGBUILDs, not optimized core/extra rebuilds.
    applies_to: |origin| matches!(origin, Origin::CachyOS(_)),
};

pub fn bundled() -> io::Result<Vec<Fix>> {
    parse(include_str!("../data/cachyos.json"))
}

fn build(version: &str) -> bool {
    let Some((version, pkgrel)) = version.rsplit_once('-') else {
        return false;
    };
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let pkgver = match version.split_once(':') {
        Some((epoch, v)) if digits(epoch) => v,
        Some(_) => return false,
        None => version,
    };
    token(pkgver) && !pkgver.contains([':', '-']) && pkgrel.split('.').all(digits)
}

fn parse(data: &str) -> io::Result<Vec<Fix>> {
    let invalid = || io::Error::other("invalid reviewed CachyOS fix data");
    let records: Vec<Fix> = serde_json::from_str(data).map_err(|_| invalid())?;
    if records.is_empty() {
        return Err(invalid());
    }
    let mut keys = HashSet::new();
    for fix in &records {
        if !token(&fix.package)
            || !cve(&fix.cve)
            || fix.summary.trim().is_empty()
            || !fix
                .summary
                .bytes()
                .all(|b| b == b' ' || b.is_ascii_graphic())
            || !fix.source.starts_with("https://")
            || !token(&fix.source)
            || !build(&fix.affected)
            || !build(&fix.fixed)
            || !pacman_vercmp(&fix.affected, &fix.fixed).is_lt()
            || !keys.insert((&fix.package, &fix.cve, &fix.affected))
            || !keys.insert((&fix.package, &fix.cve, &fix.fixed))
        {
            return Err(invalid());
        }
    }
    Ok(records)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reviewed_fixes_require_unambiguous_versions_and_evidence() {
        let source = r#"{"package":"example","affected":"1:2.1-1","fixed":"1:2.1-2","cve":"CVE-2026-1234","summary":"Example fix","source":"https://example.org/fix"}"#;
        let row = format!("[{source}]");
        assert!(parse(&row).is_ok());
        for malformed in [
            "[]".into(),
            format!("[{source},{source}]"),
            row.replace("https://", "http://"),
            row.replace("CVE-", "BAD-"),
            row.replace("Example fix", " "),
            row.replace("Example fix", "bad\\u001b[0m"),
            row.replace(r#""summary":"Example fix","#, ""),
            row.replace("1:2.1-1", "1:2.1-2"),
            row.replace("1:2.1-1", "1:2.1-3"),
            row.replace("1:2.1-1", "1:2.1"),
            row.replace("1:2.1-1", "bad:2.1-1"),
            row.replace("1:2.1-1", "1:2.1-invalid"),
            row.replace("example", "ex\\u001bample"),
        ] {
            assert!(parse(&malformed).is_err(), "{malformed}");
        }
    }
}
