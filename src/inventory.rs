use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::io;

pub mod pacman;

pub type Compare = fn(&str, &str) -> Ordering;
pub type Packages<'a> = BTreeMap<&'a str, Installed<'a>>;

pub struct Backend {
    pub program: &'static str,
    pub args: &'static [&'static str],
    pub parse: fn(&[u8]) -> io::Result<Packages<'_>>,
    pub compare: Compare,
    pub reports_origin: bool,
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
