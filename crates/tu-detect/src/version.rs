//! Version comparison for Lenovo rule values.

use std::cmp::Ordering;
use tu_catalog::{VersionBound, VersionSpec};

/// Compares dotted versions segment by segment. Numeric segments compare as
/// numbers, others case-insensitively as text; missing segments count as 0.
pub fn compare(a: &str, b: &str) -> Ordering {
    let seg = |s: &str| -> Vec<String> { s.trim().split(['.', ',']).map(|p| p.trim().to_string()).collect() };
    let (a, b) = (seg(a), seg(b));
    for i in 0..a.len().max(b.len()) {
        let x = a.get(i).map(String::as_str).unwrap_or("0");
        let y = b.get(i).map(String::as_str).unwrap_or("0");
        let ord = match (x.parse::<u64>(), y.parse::<u64>()) {
            (Ok(x), Ok(y)) => x.cmp(&y),
            _ => x.to_ascii_lowercase().cmp(&y.to_ascii_lowercase()),
        };
        if ord != Ordering::Equal {
            return ord;
        }
    }
    Ordering::Equal
}

/// True when `installed` satisfies `spec`. With `hex2dec` the spec values are
/// hexadecimal and `installed` is decimal (UEFI ESRT firmware versions).
pub fn satisfies(spec: &VersionSpec, installed: &str) -> bool {
    let norm = |v: &str| -> Option<String> {
        if spec.hex2dec { u64::from_str_radix(v.trim(), 16).ok().map(|n| n.to_string()) } else { Some(v.to_string()) }
    };
    match &spec.kind {
        VersionBound::Exact(v) => norm(v).is_some_and(|v| compare(installed, &v) == Ordering::Equal),
        VersionBound::Range { min, max } => {
            let lower_ok = match min {
                Some(m) => norm(m).is_some_and(|m| compare(installed, &m) != Ordering::Less),
                None => true,
            };
            let upper_ok = match max {
                Some(m) => norm(m).is_some_and(|m| compare(installed, &m) != Ordering::Greater),
                None => true,
            };
            lower_ok && upper_ok
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(s: &str) -> VersionSpec {
        VersionSpec::parse(s, false)
    }

    #[test]
    fn compares_numerically() {
        assert_eq!(compare("10.0.2", "9.9.9"), Ordering::Greater);
        assert_eq!(compare("1.2", "1.2.0.0"), Ordering::Equal);
        assert_eq!(compare("5.5.2339.1061", "5.5.2339.999"), Ordering::Greater);
    }

    #[test]
    fn range_semantics() {
        assert!(satisfies(&spec("1.2^"), "1.2"));
        assert!(satisfies(&spec("1.2^"), "1.10"));
        assert!(!satisfies(&spec("1.2^"), "1.1"));
        assert!(satisfies(&spec("^3"), "2.9"));
        assert!(!satisfies(&spec("^3"), "3.1"));
        assert!(satisfies(&spec("1^2"), "1.5"));
        assert!(!satisfies(&spec("1^2"), "2.1"));
        assert!(satisfies(&spec("19045"), "19045"));
        assert!(!satisfies(&spec("19045"), "19044"));
    }

    #[test]
    fn hex2dec_compares_firmware_versions() {
        let s = VersionSpec::parse("C05A0818^", true);
        assert!(satisfies(&s, &0xC05A0818u32.to_string()));
        assert!(!satisfies(&s, &0xC05A0817u32.to_string()));
    }
}
