//! Update sources: the Lenovo online catalog and local/UNC repositories in the
//! Thin Installer / Update Retriever layout (one sub-folder per package with its
//! descriptor and files, optionally indexed by `database.xml`).
//!
//! Every descriptor's XML signature is verified regardless of the source.

pub mod database;

pub use database::DbPackage;

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tu_catalog::{CustomSignature, HashCheck, Package, Severity, Signer};

pub const LENOVO_CATALOG_URL: &str = "https://download.lenovo.com/catalog/";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    /// Lenovo catalog `<catalog_url><MTM4>_<Win10|Win11>.xml`.
    Lenovo { catalog_url: String },
    /// Local or UNC repository folder.
    Folder {
        path: PathBuf,
        /// Accepted Update Retriever statuses when `database.xml` exists.
        statuses: Vec<String>,
        /// Accept custom packages (`Type=Local` in `database.xml`) without a
        /// Lenovo signature, trusting only the file hashes in their descriptor.
        /// Anyone who can write to the repository can then run code on clients.
        allow_local: bool,
        /// SHA-1 thumbprints of certificates trusted to sign custom packages.
        /// A signed custom package is accepted when its signature verifies
        /// against one of them; an invalid signature is always rejected.
        trusted_signers: Vec<String>,
    },
}

impl Source {
    pub fn describe(&self) -> String {
        match self {
            Source::Lenovo { catalog_url } => format!("lenovo {catalog_url}"),
            Source::Folder { path, .. } => format!("folder {}", path.display()),
        }
    }
}

/// The system updates are searched for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    /// First four characters of the machine type, e.g. `21V8`.
    pub mtm4: String,
    pub os: TargetOs,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetOs {
    Win10,
    Win11,
}

impl TargetOs {
    pub fn from_build(build: u32) -> Self {
        if build >= 22000 { Self::Win11 } else { Self::Win10 }
    }
    pub fn catalog_name(self) -> &'static str {
        match self {
            Self::Win10 => "Win10",
            Self::Win11 => "Win11",
        }
    }
    pub fn database_name(self) -> &'static str {
        match self {
            Self::Win10 => "Windows 10",
            Self::Win11 => "Windows 11",
        }
    }
}

/// Why a package is trusted.
#[derive(Debug, Clone)]
pub enum Trust {
    /// Descriptor carries a valid Lenovo signature.
    Lenovo(Signer),
    /// Custom package signed with a certificate from `trusted_signers`.
    Custom(Signer),
    /// Unsigned custom package from a repository that allows them; only the
    /// file hashes in its descriptor are checked.
    Local,
}

impl Trust {
    pub fn is_local(&self) -> bool {
        matches!(self, Trust::Local)
    }

    /// Lenovo packages must ship Authenticode-signed executables; custom
    /// packages are pinned by the hashes in their descriptor only.
    pub fn requires_authenticode(&self) -> bool {
        matches!(self, Trust::Lenovo(_))
    }
}

/// A verified package and where its files are.
#[derive(Debug, Clone)]
pub struct Candidate {
    pub package: Package,
    pub trust: Trust,
    pub origin: Origin,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Origin {
    /// Files are downloaded from `base_url` + file name.
    Remote { base_url: String },
    /// Files are in this folder.
    Folder { dir: PathBuf },
}

/// A source or package that could not be used; reported, never silently dropped.
#[derive(Debug, Clone)]
pub struct Problem {
    pub location: String,
    pub message: String,
}

#[derive(Debug, Default)]
pub struct Loaded {
    pub candidates: Vec<Candidate>,
    pub problems: Vec<Problem>,
    /// Non-fatal observations (e.g. stale catalog checksum).
    pub warnings: Vec<String>,
}

pub trait Http {
    fn get(&self, url: &str) -> Result<Vec<u8>, String>;

    /// Streams `url` to `dest`, reading at most `max_bytes` (+1 to detect
    /// oversize); returns the number of bytes written.
    fn download(&self, url: &str, dest: &Path, max_bytes: u64) -> Result<u64, String> {
        let bytes = self.get(url)?;
        let len = bytes.len() as u64;
        if len > max_bytes {
            return Err(format!("{url}: larger than expected {max_bytes} bytes"));
        }
        std::fs::write(dest, &bytes).map_err(|e| format!("{}: {e}", dest.display()))?;
        Ok(len)
    }
}

/// HTTPS client using the Windows certificate store and system proxy settings.
pub struct UreqHttp(ureq::Agent);

impl UreqHttp {
    pub fn new() -> Self {
        let tls = ureq::tls::TlsConfig::builder().root_certs(ureq::tls::RootCerts::PlatformVerifier).build();
        let config = ureq::Agent::config_builder()
            .tls_config(tls)
            .timeout_global(Some(Duration::from_secs(60)))
            .https_only(true)
            .build();
        Self(ureq::Agent::new_with_config(config))
    }
}

impl Default for UreqHttp {
    fn default() -> Self {
        Self::new()
    }
}

impl Http for UreqHttp {
    fn get(&self, url: &str) -> Result<Vec<u8>, String> {
        let mut response = self.0.get(url).call().map_err(|e| e.to_string())?;
        response.body_mut().with_config().limit(32 * 1024 * 1024).read_to_vec().map_err(|e| e.to_string())
    }

    fn download(&self, url: &str, dest: &Path, max_bytes: u64) -> Result<u64, String> {
        use std::io::Read;
        // No global timeout for large files; the connection timeouts still apply.
        let response = self.0.get(url).config().timeout_global(None).build().call().map_err(|e| format!("{url}: {e}"))?;
        let mut reader = response.into_body().into_reader().take(max_bytes.saturating_add(1));
        let mut file = std::fs::File::create(dest).map_err(|e| format!("{}: {e}", dest.display()))?;
        let written = std::io::copy(&mut reader, &mut file).map_err(|e| format!("{url}: {e}"))?;
        if written > max_bytes {
            return Err(format!("{url}: larger than expected {max_bytes} bytes"));
        }
        Ok(written)
    }
}

/// Loads candidates from all sources in order; the first source that provides a
/// package id wins. An unavailable source is reported and the next one is used.
pub fn load_all(sources: &[Source], target: &Target, http: &dyn Http) -> Loaded {
    let mut all = Loaded::default();
    let mut seen = HashSet::new();
    for source in sources {
        let loaded = match source {
            Source::Lenovo { catalog_url } => load_lenovo(catalog_url, target, http),
            Source::Folder { path, statuses, allow_local, trusted_signers } => {
                load_folder(path, statuses, &LocalPolicy { allow_unsigned: *allow_local, trusted: trusted_signers }, target)
            }
        };
        match loaded {
            Ok(mut l) => {
                l.candidates.retain(|c| seen.insert(c.package.id.to_ascii_lowercase()));
                all.candidates.append(&mut l.candidates);
                all.problems.append(&mut l.problems);
                all.warnings.append(&mut l.warnings);
            }
            Err(message) => all.problems.push(Problem { location: source.describe(), message }),
        }
    }
    all
}

fn load_lenovo(catalog_url: &str, target: &Target, http: &dyn Http) -> Result<Loaded, String> {
    let base = if catalog_url.ends_with('/') { catalog_url.to_string() } else { format!("{catalog_url}/") };
    let url = format!("{base}{}_{}.xml", target.mtm4, target.os.catalog_name());
    let catalog = http.get(&url).map_err(|e| format!("{url}: {e}"))?;
    let entries = tu_catalog::parse_catalog(&catalog).map_err(|e| format!("{url}: {e}"))?;

    let mut loaded = Loaded::default();
    for entry in entries {
        let result = http.get(&entry.location).and_then(|bytes| {
            if tu_catalog::check_descriptor_hash(&bytes, &entry) == HashCheck::Mismatch {
                loaded.warnings.push(format!("{}: catalog checksum is stale (signature still verified)", entry.location));
            }
            tu_catalog::parse_package(&bytes).map_err(|e| e.to_string())
        });
        match result {
            Ok((package, signer)) => {
                let base_url = entry.location[..=entry.location.rfind('/').unwrap_or(0)].to_string();
                loaded.candidates.push(Candidate { package, trust: Trust::Lenovo(signer), origin: Origin::Remote { base_url } });
            }
            Err(message) => loaded.problems.push(Problem { location: entry.location, message }),
        }
    }
    Ok(loaded)
}

/// How custom (`Type=Local`) packages of a folder repository are trusted.
struct LocalPolicy<'a> {
    allow_unsigned: bool,
    trusted: &'a [String],
}

fn load_folder(root: &Path, statuses: &[String], policy: &LocalPolicy, target: &Target) -> Result<Loaded, String> {
    if !root.is_dir() {
        return Err("repository folder not found".into());
    }
    let mut loaded = Loaded::default();
    let db_path = root.join("database.xml");
    if db_path.is_file() {
        let xml = std::fs::read_to_string(&db_path).map_err(|e| format!("{}: {e}", db_path.display()))?;
        let db = database::parse(&xml).map_err(|e| format!("{}: {e}", db_path.display()))?;
        for entry in db {
            if !entry.supports(&target.mtm4, target.os.database_name())
                || !statuses.iter().any(|s| s.eq_ignore_ascii_case(&entry.status))
            {
                continue;
            }
            let rel = entry.local_path.trim_start_matches(['\\', '/']).replace('\\', std::path::MAIN_SEPARATOR_STR);
            let file = root.join(rel);
            let local = entry.kind.eq_ignore_ascii_case("Local");
            let read = if local { read_local_descriptor(&file, policy) } else { read_descriptor(&file) };
            match read {
                Ok(mut c) => {
                    if let Some(s) = severity_from_db(&entry.severity) {
                        c.package.severity = s;
                    }
                    loaded.candidates.push(c);
                }
                Err(message) => loaded.problems.push(Problem { location: file.display().to_string(), message }),
            }
        }
    } else {
        // Thin Installer behaviour without database.xml: every sub-folder is searched.
        let mut dirs: Vec<_> = std::fs::read_dir(root)
            .map_err(|e| e.to_string())?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.is_dir())
            .collect();
        dirs.sort();
        for dir in dirs {
            let Ok(entries) = std::fs::read_dir(&dir) else { continue };
            let mut xmls: Vec<_> = entries
                .filter_map(|e| e.ok().map(|e| e.path()))
                .filter(|p| p.extension().is_some_and(|x| x.eq_ignore_ascii_case("xml")))
                .collect();
            xmls.sort();
            for file in xmls {
                if !looks_like_descriptor(&file) {
                    continue;
                }
                match read_descriptor(&file) {
                    Ok(c) => loaded.candidates.push(c),
                    Err(message) => loaded.problems.push(Problem { location: file.display().to_string(), message }),
                }
            }
        }
    }
    Ok(loaded)
}

fn read_descriptor(file: &Path) -> Result<Candidate, String> {
    let bytes = std::fs::read(file).map_err(|e| e.to_string())?;
    let (package, signer) = tu_catalog::parse_package(&bytes).map_err(|e| e.to_string())?;
    let dir = file.parent().map(Path::to_path_buf).unwrap_or_default();
    Ok(Candidate { package, trust: Trust::Lenovo(signer), origin: Origin::Folder { dir } })
}

/// Custom package listed as `Type=Local`: signed by a trusted certificate, or
/// unsigned when the repository allows that.
fn read_local_descriptor(file: &Path, policy: &LocalPolicy) -> Result<Candidate, String> {
    let bytes = std::fs::read(file).map_err(|e| e.to_string())?;
    let (package, signature) = tu_catalog::parse_package_custom(&bytes, policy.trusted).map_err(|e| e.to_string())?;
    let trust = match signature {
        CustomSignature::Lenovo(s) => Trust::Lenovo(s),
        CustomSignature::Trusted(s) => Trust::Custom(s),
        CustomSignature::Unsigned if policy.allow_unsigned => Trust::Local,
        CustomSignature::Unsigned => {
            return Err("unsigned custom (Local) package skipped: sign it or set allow_unsigned_local".into());
        }
    };
    let dir = file.parent().map(Path::to_path_buf).unwrap_or_default();
    Ok(Candidate { package, trust, origin: Origin::Folder { dir } })
}

/// Cheap check that an XML file is a package descriptor (`<Package` root) so
/// unrelated XML files in package folders are not reported as problems.
fn looks_like_descriptor(file: &Path) -> bool {
    std::fs::read(file)
        .map(|b| {
            let head = String::from_utf8_lossy(&b[..b.len().min(512)]);
            head.contains("<Package ")
        })
        .unwrap_or(false)
}

fn severity_from_db(s: &str) -> Option<Severity> {
    match s.to_ascii_lowercase().as_str() {
        "critical" => Some(Severity::Critical),
        "recommended" => Some(Severity::Recommended),
        "optional" => Some(Severity::Optional),
        _ => None,
    }
}

#[cfg(test)]
mod tests;
