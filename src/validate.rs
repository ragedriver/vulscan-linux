pub fn token(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_graphic())
}

pub fn digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

pub fn cve(s: &str) -> bool {
    let Some((year, id)) = s.strip_prefix("CVE-").and_then(|s| s.split_once('-')) else {
        return false;
    };
    year.len() == 4 && id.len() >= 4 && year.bytes().chain(id.bytes()).all(|b| b.is_ascii_digit())
}
