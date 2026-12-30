use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

use crate::arch;
use crate::inventory::{
    Backend,
    pacman::{PACMAN, PACMAN_INFO},
};
use crate::reviewed;
use crate::tracker::Tracker;

#[cfg(test)]
mod tests;

pub struct Profile {
    pub id: &'static str,
    pub name: &'static str,
    pub inventory: &'static Backend,
    // If configured, a distribution tracker is required for a successful scan.
    pub tracker: Option<&'static Tracker>,
    pub reviewed: Option<&'static reviewed::Source>,
    pub bundled: bool,
    pub curl: bool,
    pub kev: bool,
    pub kernels: &'static [&'static str],
}

impl Profile {
    pub fn supports_kernel(&self, name: &str) -> bool {
        self.kernels.contains(&name)
    }
}

pub const ARCH: Profile = Profile {
    id: "arch",
    name: "Arch Linux",
    inventory: &PACMAN,
    tracker: Some(&arch::TRACKER),
    reviewed: None,
    bundled: true,
    curl: true,
    kev: true,
    kernels: &["linux", "linux-lts"],
};

pub const CACHYOS: Profile = Profile {
    id: "cachyos",
    name: "CachyOS",
    inventory: &PACMAN_INFO,
    tracker: None,
    reviewed: Some(&crate::cachyos::REVIEWED),
    bundled: true,
    curl: true,
    kev: true,
    kernels: crate::cachyos::KERNELS,
};

const SUPPORTED: &[Profile] = &[ARCH, CACHYOS];

pub fn supported() -> String {
    SUPPORTED
        .iter()
        .map(|p| p.name)
        .collect::<Vec<_>>()
        .join(", ")
}

pub fn detect(root: &Path) -> io::Result<&'static Profile> {
    // The local file replaces the vendor file, even if it is empty or invalid.
    let file = match File::open(root.join("etc/os-release")) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            File::open(root.join("usr/lib/os-release"))
        }
        result => result,
    }
    .map_err(|e| io::Error::other(format!("could not open os-release: {e}")))?;
    const LIMIT: u64 = 64 * 1024;
    let mut contents = String::new();
    file.take(LIMIT + 1)
        .read_to_string(&mut contents)
        .map_err(|e| io::Error::other(format!("could not read os-release: {e}")))?;
    if contents.len() > LIMIT as usize {
        return Err(io::Error::other("os-release is too large"));
    }
    select(&contents)
}

fn select(contents: &str) -> io::Result<&'static Profile> {
    // Read only the last ID assignment. No shell expansion, ID_LIKE fallback
    // or package manager probing can authorize a distribution's feeds.
    let value = contents
        .lines()
        .rev()
        .find_map(|line| line.trim_ascii().strip_prefix("ID="))
        .ok_or_else(|| io::Error::other("missing ID in os-release"))?;
    let id = ['"', '\'']
        .into_iter()
        .find_map(|quote| value.strip_prefix(quote)?.strip_suffix(quote))
        .unwrap_or(value);
    if id.is_empty()
        || !id
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
    {
        return Err(io::Error::other("invalid ID in os-release"));
    }
    SUPPORTED.iter().find(|p| p.id == id).ok_or_else(|| {
        io::Error::other(format!(
            "unsupported distribution '{id}' (supported: {})",
            supported()
        ))
    })
}
