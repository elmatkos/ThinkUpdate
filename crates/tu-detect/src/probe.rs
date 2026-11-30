//! System facts needed to evaluate rules. Implemented for real Windows systems
//! in `tu-platform`; tests use an in-memory implementation.

/// Operating system identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OsInfo {
    /// Lenovo family token: `WIN11`, `WIN10`, ...
    pub family: String,
    /// Lenovo edition token (`PRO`, `ENT`, ...) if known.
    pub edition: Option<String>,
    /// Windows build number (e.g. 26200).
    pub build: u32,
    /// CPU address width in bits (32 or 64).
    pub address_width: u8,
}

/// A present PnP device and its installed driver.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Device {
    /// Hardware IDs followed by compatible IDs, as reported by Windows.
    pub ids: Vec<String>,
    pub driver_version: Option<String>,
    /// Driver date as `YYYY-MM-DD`.
    pub driver_date: Option<String>,
}

/// A UEFI ESRT firmware resource (`UEFI\RES_{guid}`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Firmware {
    pub hardware_id: String,
    /// Current version as a decimal number.
    pub version: u64,
}

pub trait SystemProbe {
    fn os(&self) -> &OsInfo;
    /// BIOS identifier, e.g. `N4OET51W`.
    fn bios_version(&self) -> &str;
    /// Embedded controller version, e.g. `1.11`.
    fn ec_version(&self) -> Option<&str>;
    fn devices(&self) -> &[Device];
    fn firmware(&self) -> &[Firmware];
    /// Value of an environment-like variable used in descriptor paths
    /// (`WINDOWS`, `ProgramFiles`, ...), without the surrounding `%`.
    fn variable(&self, name: &str) -> Option<String>;
    /// Registry value as text; `key` is a full path (`HKEY_LOCAL_MACHINE\...`).
    fn registry_value(&self, key: &str, name: &str) -> Option<String>;
    fn registry_key_exists(&self, key: &str) -> bool;
    fn file_exists(&self, path: &str) -> bool;
    fn file_version(&self, path: &str) -> Option<String>;
    /// Runs a detection helper and returns its exit code (`None` if it could not run).
    fn run_external(&self, command: &str) -> Option<i64>;
    /// Version of an installed package by descriptor name (for `_Coreq`).
    fn installed_package_version(&self, name: &str) -> Option<String>;
}
