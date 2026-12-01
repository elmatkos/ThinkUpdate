//! System probes for the applicability engine.
//!
//! - [`SysrecoProbe`]: offline, from a Lenovo inventory file (any OS).
//! - `WindowsProbe` (Windows only): the live system.

#[cfg(windows)]
mod certsign;
mod sysreco;
#[cfg(windows)]
mod trust;
#[cfg(windows)]
mod windows;

#[cfg(windows)]
pub use certsign::StoreCertificate;
pub use sysreco::{Error as SysrecoError, SysrecoProbe, export as export_inventory};
#[cfg(windows)]
pub use trust::{is_elevated, verify_authenticode};
#[cfg(windows)]
pub use windows::WindowsProbe;

/// BIOS identifier from the SMBIOS version string: `N4OET51W (1.14 )` -> `N4OET51W`.
pub fn bios_id(smbios_version: &str) -> String {
    smbios_version.split_whitespace().next().unwrap_or("").to_string()
}

/// Lenovo edition token from a Windows product name or EditionID.
/// Only `PRO` and `ENT` occur in descriptors; other editions return `None`
/// so that edition-specific values fall back to family matching.
pub fn edition_token(name: &str) -> Option<String> {
    let n = name.to_ascii_lowercase();
    if n.contains("enterprise") {
        Some("ENT".into())
    } else if n.contains("pro") {
        Some("PRO".into())
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bios_and_edition() {
        assert_eq!(bios_id("N4OET51W (1.14 )"), "N4OET51W");
        assert_eq!(edition_token("Microsoft Windows 11 Pro").as_deref(), Some("PRO"));
        assert_eq!(edition_token("Professional").as_deref(), Some("PRO"));
        assert_eq!(edition_token("Enterprise").as_deref(), Some("ENT"));
        assert_eq!(edition_token("Core"), None);
    }
}
