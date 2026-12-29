use std::collections::BTreeMap;
use std::io;

use super::{Backend, Installed, Origin, Packages};
use crate::validate::token;

#[cfg(test)]
mod tests;

pub const PACMAN: Backend = Backend {
    program: "pacman",
    args: &["-Q", "--color", "never"],
    parse: packages,
    compare: amivuln_version::pacman_vercmp,
    reports_origin: false,
};

pub const PACMAN_INFO: Backend = Backend {
    args: &["-Qi", "--color", "never"],
    parse: info,
    reports_origin: true,
    ..PACMAN
};

pub fn packages(raw: &[u8]) -> io::Result<Packages<'_>> {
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
        if packages
            .insert(
                name,
                Installed {
                    version,
                    origin: Origin::Unknown,
                },
            )
            .is_some()
        {
            return Err(io::Error::other("pacman returned duplicate package names"));
        }
    }
    if packages.is_empty() {
        return Err(io::Error::other("pacman returned no installed packages"));
    }
    Ok(packages)
}

// Only the custom repositories share the reviewed CachyOS PKGBUILDs. An
// optimized core or extra rebuild can carry a different patch set.
fn origin(repo: &str) -> Origin<'_> {
    match repo {
        "cachyos" | "cachyos-v3" | "cachyos-v4" | "cachyos-znver4" => Origin::CachyOS(repo),
        "cachyos-core-v3"
        | "cachyos-core-v4"
        | "cachyos-core-znver4"
        | "cachyos-extra-v3"
        | "cachyos-extra-v4"
        | "cachyos-extra-znver4" => Origin::CachyOSRebuild(repo),
        "core" | "extra" | "multilib" | "core-testing" | "extra-testing" | "multilib-testing"
        | "core-staging" | "extra-staging" | "multilib-staging" => Origin::Arch(repo),
        "" | "None" | "none" | "local" | "unknown" | "Unknown" | "(null)" | "(none)"
        | "(unknown)" | "N/A" => Origin::Unknown,
        _ if repo.len() <= 128
            && repo
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b)) =>
        {
            Origin::ThirdParty(repo)
        }
        _ => Origin::Unknown,
    }
}

// Read one batch in the C locale. CachyOS normally prints Installed From
// before Name. Stock pacman and older entries may omit it altogether.
fn info(raw: &[u8]) -> io::Result<Packages<'_>> {
    let mut packages = BTreeMap::new();
    let (mut name, mut version, mut repository) = (None, None, None);
    let mut in_record = false;
    let invalid = || io::Error::other("invalid pacman package information");
    // A final empty line also flushes the last record without a trailing newline.
    for line in raw.split(|b| *b == b'\n').chain([b"".as_slice()]) {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() {
            if in_record {
                let name = name.take().ok_or_else(invalid)?;
                let version = version.take().ok_or_else(invalid)?;
                let origin = repository.take().map_or(Origin::Unknown, origin);
                if packages
                    .insert(name, Installed { version, origin })
                    .is_some()
                {
                    return Err(io::Error::other("pacman returned duplicate package names"));
                }
                in_record = false;
            }
            continue;
        }
        in_record = true;
        // Ignore wrapped descriptions and dependencies. Only decode the
        // fields we consume, since unrelated metadata can contain arbitrary bytes.
        if line[0].is_ascii_whitespace() {
            continue;
        }
        let colon = line.iter().position(|b| *b == b':').ok_or_else(invalid)?;
        let key = std::str::from_utf8(&line[..colon])
            .unwrap_or_default()
            .trim_end_matches([' ', '\t']);
        let field = match key {
            "Name" => &mut name,
            "Version" => &mut version,
            "Installed From" => &mut repository,
            _ => continue,
        };
        let value = std::str::from_utf8(&line[colon + 1..])
            .unwrap_or_default()
            .trim_matches([' ', '\t']);
        if (key != "Installed From" && !token(value)) || field.replace(value).is_some() {
            return Err(invalid());
        }
    }
    if packages.is_empty() {
        return Err(io::Error::other("pacman returned no installed packages"));
    }
    Ok(packages)
}
