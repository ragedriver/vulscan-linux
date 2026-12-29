use std::io;

use serde::Deserialize;

use crate::inventory::Origin;

pub struct Source {
    pub load: fn() -> io::Result<Vec<Fix>>,
    pub applies_to: fn(Origin) -> bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Fix {
    pub package: String,
    pub affected: String,
    pub fixed: String,
    pub cve: String,
    pub summary: String,
    pub source: String,
}
