//! Data model of Lenovo update catalogs and package descriptors.

/// One `<package>` entry of a catalog (`<MTM>_<OS>.xml`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogEntry {
    /// URL of the package descriptor XML.
    pub location: String,
    pub category: String,
    /// Expected SHA-256 of the descriptor (uppercase hex), if the catalog carries one.
    pub sha256: Option<String>,
}

/// A package descriptor (`<Package>`).
#[derive(Debug, Clone)]
pub struct Package {
    pub id: String,
    pub name: String,
    pub version: String,
    pub title: String,
    pub vendor: String,
    pub release_date: Option<String>,
    pub signing_time: Option<String>,
    pub severity: Severity,
    /// Severity that applies instead of `severity` when the rule evaluates true.
    pub severity_override: Option<(Severity, Rule)>,
    pub reboot: RebootType,
    pub package_type: PackageType,
    pub brand: Option<u8>,
    pub disk_space_needed: Option<u64>,
    pub extract_command: Option<String>,
    pub install: Install,
    pub detect_install: Option<Rule>,
    pub dependencies: Option<Rule>,
    pub detect_version: Option<DetectVersion>,
    pub files: Files,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    Critical,
    Recommended,
    Optional,
    Other(u8),
}

impl Severity {
    pub fn from_code(code: u8) -> Self {
        match code {
            1 => Self::Critical,
            2 => Self::Recommended,
            3 => Self::Optional,
            other => Self::Other(other),
        }
    }
}

/// `Reboot@type`: 0 none, 1 forced by package, 3 required (tool reboots),
/// 4 forced shutdown, 5 delayed forced reboot (BIOS/firmware).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RebootType(pub u8);

/// `PackageType@type`: 1 application, 2 driver, 3 BIOS, 4 firmware; 0 is reserved but occurs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PackageType(pub u8);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Install {
    pub kind: InstallKind,
    /// Return codes that mean success (`Install@rc`).
    pub success_codes: Vec<i64>,
    /// Return codes that mean "cancelled" (`Install@rccancel`).
    pub cancel_codes: Vec<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstallKind {
    Cmd {
        command_line: String,
        /// `Cmdline@context="user"`: must run in the logged-on user's session.
        user_context: bool,
    },
    Inf {
        inf_file: String,
        manufacturer: Option<String>,
        device_descriptions: Vec<String>,
    },
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Files {
    pub installer: Vec<FileEntry>,
    pub readme: Vec<FileEntry>,
    /// Helper programs used by `_ExternalDetection`.
    pub external: Vec<FileEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileEntry {
    pub name: String,
    /// Stored in the descriptor's `CRC` element despite the name.
    pub hash: FileHash,
    pub size: u64,
}

/// File digest, uppercase hex. SHA-1 occurs only in old (2017) descriptors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileHash {
    Sha256(String),
    Sha1(String),
}

/// `DetectVersion`: where the installed version of the package is read from.
/// It is informational (version display), not an applicability rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DetectVersion {
    /// Driver version of any of these device IDs.
    Inf { pnp_ids: Vec<String> },
    /// File version of this path (may contain `%WINDOWS%`).
    File(String),
    Registry { key: String, value_name: String },
    Unknown(String),
}

/// Applicability rule tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rule {
    And(Vec<Rule>),
    Or(Vec<Rule>),
    Not(Box<Rule>),
    Condition(Condition),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Condition {
    PnpId(String),
    Driver { hardware_ids: Vec<String>, version: Option<VersionSpec>, date: Option<String> },
    Os(Vec<String>),
    Bios(Vec<String>),
    WindowsBuildVersion(VersionSpec),
    CpuAddressWidth(u8),
    ExternalDetection { command: String, success_codes: Vec<i64> },
    Firmware { hardware_ids: Vec<String>, version: Option<VersionSpec> },
    RegistryKeyValue {
        value_type: Option<String>,
        key: String,
        value_name: String,
        version: Option<VersionSpec>,
        value: Option<String>,
    },
    RegistryKey(String),
    FileExists(String),
    FileVersion { file: String, version: VersionSpec },
    EmbeddedControllerVersion(VersionSpec),
    Coreq { name: String, version: Option<VersionSpec> },
    /// Rule node not known to this version; never evaluates as applicable.
    Unknown(String),
}

/// Version constraint: `A` exact, `A^` at least A, `^B` at most B, `A^B` inclusive range.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionSpec {
    pub kind: VersionBound,
    /// `hex2dec="True"`: the installed value is hex and must be converted before comparing.
    pub hex2dec: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VersionBound {
    Exact(String),
    Range { min: Option<String>, max: Option<String> },
}

/// Readable form for rule traces: `= 1.2`, `>= 1.2`, `<= 2.0`, `1.2 .. 2.0`.
impl std::fmt::Display for VersionSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.kind {
            VersionBound::Exact(v) => write!(f, "= {v}")?,
            VersionBound::Range { min: Some(a), max: Some(b) } => write!(f, "{a} .. {b}")?,
            VersionBound::Range { min: Some(a), max: None } => write!(f, ">= {a}")?,
            VersionBound::Range { min: None, max: Some(b) } => write!(f, "<= {b}")?,
            VersionBound::Range { min: None, max: None } => write!(f, "any")?,
        }
        if self.hex2dec { write!(f, " (hex)") } else { Ok(()) }
    }
}

impl VersionSpec {
    pub fn parse(text: &str, hex2dec: bool) -> Self {
        let text = text.trim();
        let kind = match text.split_once('^') {
            None => VersionBound::Exact(text.to_string()),
            Some((min, max)) => VersionBound::Range {
                min: Some(min.trim()).filter(|s| !s.is_empty()).map(str::to_string),
                max: Some(max.trim()).filter(|s| !s.is_empty()).map(str::to_string),
            },
        };
        Self { kind, hex2dec }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn range(min: Option<&str>, max: Option<&str>) -> VersionBound {
        VersionBound::Range { min: min.map(Into::into), max: max.map(Into::into) }
    }

    #[test]
    fn parses_version_specs() {
        assert_eq!(VersionSpec::parse("1.2", false).kind, VersionBound::Exact("1.2".into()));
        assert_eq!(VersionSpec::parse("1.2^", false).kind, range(Some("1.2"), None));
        assert_eq!(VersionSpec::parse("^3", false).kind, range(None, Some("3")));
        assert_eq!(VersionSpec::parse("1.2^3.4", false).kind, range(Some("1.2"), Some("3.4")));
    }
}
