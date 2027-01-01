use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::io;

pub mod pacman;

pub type Compare = fn(&str, &str) -> Ordering;
pub type Packages<'a> = BTreeMap<&'a str, Installed<'a>>;

pub struct Backend {
    pub program: &'static str,
    pub args: &'static [&'static str],
    // Reads the error output of a successful query before its package list.
    // Fails if packages may be missing from that list.
    pub check: fn(&[u8]) -> io::Result<Notices>,
    pub parse: fn(&[u8]) -> io::Result<Packages<'_>>,
    pub compare: Compare,
    pub reports_origin: bool,
}

// Messages that don't affect which packages were listed. The lines are bounded
// and safe to print.
#[derive(Debug, Default, PartialEq)]
pub struct Notices {
    pub shown: Vec<String>,
    pub hidden: usize,
}

#[derive(Clone, Copy, Debug)]
pub struct Installed<'a> {
    pub version: &'a str,
    pub origin: Origin<'a>,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Origin<'a> {
    CachyOS(&'a str),
    CachyOSRebuild(&'a str),
    Arch(&'a str),
    ThirdParty(&'a str),
    Unknown,
}

impl<'a> Origin<'a> {
    pub fn repository(self) -> &'a str {
        match self {
            Self::CachyOS(repo)
            | Self::CachyOSRebuild(repo)
            | Self::Arch(repo)
            | Self::ThirdParty(repo) => repo,
            Self::Unknown => "unknown",
        }
    }
}
