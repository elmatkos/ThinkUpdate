//! Update Retriever replacement: builds and maintains a repository (package
//! folders + `database.xml`) that Thin Installer, System Update and ThinkUpdate
//! can use.
//!
//! A package enters the repository only after its descriptor signature, every
//! file's size and hash, and the Authenticode signature of executables were
//! verified. Packages are downloaded into `<id>.partial` and renamed when
//! complete; `database.xml` is backed up and replaced atomically.

pub mod custom;

pub use custom::{CustomPackage, Detection};

use std::path::{Path, PathBuf};
use tu_catalog::{FileEntry, HashCheck, Package, Severity};
use tu_repo::database::{self, DbPackage};
use tu_repo::{Http, TargetOs};

pub const DATABASE_FILE: &str = "database.xml";
/// Thin Installer validates `database.xml` against this schema and rejects the
/// repository without it (verified on X1C14). Same schema Update Retriever writes.
pub const SCHEMA_FILE: &str = "database.xsd";
const SCHEMA: &str = include_str!("../database.xsd");

/// Statuses accepted by `database.xsd`.
pub const STATUSES: [&str; 6] = ["Active", "Archived", "Test", "Draft", "Hidden", "Default"];
/// Severities accepted by `database.xsd`.
pub const SEVERITIES: [&str; 4] = ["Critical", "Recommended", "Optional", "Default"];

pub struct Repository {
    root: PathBuf,
    packages: Vec<DbPackage>,
}

/// What `add_system` did.
#[derive(Debug, Default)]
pub struct AddReport {
    /// New packages downloaded into the repository.
    pub added: Vec<String>,
    /// Packages already present that now also list this system.
    pub linked: Vec<String>,
    /// Packages already present for this system.
    pub unchanged: usize,
    /// Packages excluded by the filter.
    pub filtered: usize,
    /// Packages that could not be added (with reason).
    pub problems: Vec<String>,
    pub warnings: Vec<String>,
}

/// Result of [`Repository::find_obsolete`].
#[derive(Debug, Default)]
pub struct PruneReport {
    /// Package ids no longer offered for any of their systems.
    pub obsolete: Vec<String>,
    pub checked_systems: usize,
    /// Catalogs that could not be read; their packages were not judged.
    pub failed_systems: Vec<String>,
}

impl Repository {
    /// Opens a repository folder, creating it when missing.
    pub fn open(root: &Path) -> Result<Self, String> {
        std::fs::create_dir_all(root).map_err(|e| format!("{}: {e}", root.display()))?;
        let db = root.join(DATABASE_FILE);
        let packages = if db.is_file() {
            let xml = std::fs::read_to_string(&db).map_err(|e| format!("{}: {e}", db.display()))?;
            database::parse(&xml).map_err(|e| format!("{}: {e}", db.display()))?
        } else {
            Vec::new()
        };
        Ok(Self { root: root.to_path_buf(), packages })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn packages(&self) -> &[DbPackage] {
        &self.packages
    }

    /// Distinct (MTM, OS) pairs the repository serves.
    pub fn systems(&self) -> Vec<(String, TargetOs)> {
        let mut out: Vec<(String, TargetOs)> = Vec::new();
        for p in &self.packages {
            for (mtm, os) in &p.systems {
                let os = match os.as_str() {
                    s if s.eq_ignore_ascii_case(TargetOs::Win11.database_name()) => TargetOs::Win11,
                    s if s.eq_ignore_ascii_case(TargetOs::Win10.database_name()) => TargetOs::Win10,
                    _ => continue, // Windows 7/8.x entries are kept but not refreshed
                };
                let mtm = mtm.to_ascii_uppercase();
                if !out.iter().any(|(m, o)| *m == mtm && *o == os) {
                    out.push((mtm, os));
                }
            }
        }
        out.sort_by(|a, b| (&a.0, a.1.catalog_name()).cmp(&(&b.0, b.1.catalog_name())));
        out
    }

    /// Writes `database.xml` (previous version kept as `database.xml.bak`) and
    /// `database.xsd` when missing.
    pub fn save(&self) -> Result<(), String> {
        let xsd = self.root.join(SCHEMA_FILE);
        if !xsd.is_file() {
            std::fs::write(&xsd, SCHEMA).map_err(|e| format!("{}: {e}", xsd.display()))?;
        }
        let db = self.root.join(DATABASE_FILE);
        let tmp = self.root.join("database.xml.tmp");
        std::fs::write(&tmp, database::write(&self.packages)).map_err(|e| format!("{}: {e}", tmp.display()))?;
        if db.is_file() {
            std::fs::copy(&db, self.root.join("database.xml.bak")).map_err(|e| format!("backup of {}: {e}", db.display()))?;
        }
        std::fs::rename(&tmp, &db).map_err(|e| format!("{}: {e}", db.display()))
    }

    /// Adds every catalog package for one machine type + OS that passes `filter`.
    /// Call [`Repository::save`] afterwards.
    #[allow(clippy::too_many_arguments)]
    pub fn add_system(
        &mut self,
        mtm4: &str,
        os: TargetOs,
        catalog_url: &str,
        filter: &dyn Fn(&Package) -> bool,
        status: &str,
        http: &dyn Http,
        log: &mut dyn FnMut(&str),
    ) -> Result<AddReport, String> {
        let mtm4 = mtm4.to_ascii_uppercase();
        let mut report = AddReport::default();
        let fetched = fetch_catalog(&mtm4, os, catalog_url, http, &mut report.problems, &mut report.warnings)?;

        for Fetched { location, descriptor, pkg } in fetched {
            if !filter(&pkg) {
                report.filtered += 1;
                continue;
            }
            let base_url = location[..=location.rfind('/').unwrap_or(0)].to_string();
            let file_name = location.rsplit('/').next().unwrap_or_default().to_string();

            if let Some(i) = self.packages.iter().position(|p| p.id.eq_ignore_ascii_case(&pkg.id)) {
                // Present already: make sure the files are complete, then link the system.
                let dir = self.root.join(&self.packages[i].id);
                if let Err(e) = self.ensure_files(&pkg, &dir, &base_url, http, log, &mut report.warnings) {
                    report.problems.push(format!("{}: {e}", pkg.id));
                    continue;
                }
                if self.packages[i].add_system(&mtm4, os.database_name()) {
                    report.linked.push(pkg.id.clone());
                } else {
                    report.unchanged += 1;
                }
                continue;
            }

            log(&format!("download {} {} - {}", pkg.id, pkg.version, pkg.title));
            match self.download_package(&pkg, &descriptor, &file_name, &base_url, http, &mut report.warnings) {
                Ok(size) => {
                    self.packages.push(DbPackage {
                        id: pkg.id.clone(),
                        name: pkg.name.clone(),
                        description: pkg.title.clone(),
                        file_name: file_name.clone(),
                        version: pkg.version.clone(),
                        release_date: pkg.release_date.as_deref().map(database::release_date).unwrap_or_default(),
                        size,
                        url: base_url,
                        mode: String::new(),
                        kind: "Quest".into(),
                        status: status.into(),
                        previous_status: "None".into(),
                        local_path: format!("\\{}\\{file_name}", pkg.id),
                        severity: severity_name(pkg.severity).into(),
                        display_license: "NotDisplay".into(),
                        systems: vec![(mtm4.clone(), os.database_name().into())],
                    });
                    report.added.push(pkg.id.clone());
                }
                Err(e) => report.problems.push(format!("{}: {e}", pkg.id)),
            }
        }
        Ok(report)
    }

    /// Packages no longer offered by the Lenovo catalog of any of their systems
    /// (Lenovo removes superseded versions from catalogs). Only Lenovo packages
    /// (`Quest`) whose every Windows 10/11 system catalog could be read are judged;
    /// `Local` packages and Windows 7/8-only packages are never obsolete.
    pub fn find_obsolete(&self, catalog_url: &str, http: &dyn Http) -> PruneReport {
        let base = if catalog_url.ends_with('/') { catalog_url.to_string() } else { format!("{catalog_url}/") };
        let mut report = PruneReport::default();
        let mut offered: std::collections::HashMap<(String, &'static str), std::collections::HashSet<String>> = Default::default();
        for (mtm, os) in self.systems() {
            let url = format!("{base}{mtm}_{}.xml", os.catalog_name());
            match http.get(&url).map_err(|e| e.to_string()).and_then(|b| tu_catalog::parse_catalog(&b).map_err(|e| e.to_string())) {
                Ok(entries) => {
                    let names = entries
                        .iter()
                        .map(|e| e.location.rsplit('/').next().unwrap_or_default().to_ascii_lowercase())
                        .collect();
                    offered.insert((mtm, os.database_name()), names);
                    report.checked_systems += 1;
                }
                Err(e) => report.failed_systems.push(format!("{url}: {e}")),
            }
        }
        for p in &self.packages {
            if !p.kind.eq_ignore_ascii_case("Quest") {
                continue;
            }
            let systems: Vec<_> = p
                .systems
                .iter()
                .filter_map(|(m, o)| {
                    [TargetOs::Win10, TargetOs::Win11]
                        .into_iter()
                        .find(|t| t.database_name().eq_ignore_ascii_case(o))
                        .map(|t| (m.to_ascii_uppercase(), t.database_name()))
                })
                .collect();
            if systems.is_empty() || systems.iter().any(|s| !offered.contains_key(s)) {
                continue;
            }
            let file = p.file_name.to_ascii_lowercase();
            if !systems.iter().any(|s| offered[s].contains(&file)) {
                report.obsolete.push(p.id.clone());
            }
        }
        report
    }

    /// Changes status and/or severity; the previous status is recorded.
    /// Returns the number of packages changed; unknown ids are an error.
    pub fn set(&mut self, ids: &[String], status: Option<&str>, severity: Option<&str>) -> Result<usize, String> {
        if let Some(s) = status
            && !STATUSES.contains(&s)
        {
            return Err(format!("invalid status {s:?}; expected one of {STATUSES:?}"));
        }
        if let Some(s) = severity
            && !SEVERITIES.contains(&s)
        {
            return Err(format!("invalid severity {s:?}; expected one of {SEVERITIES:?}"));
        }
        let indexes = self.find(ids)?;
        for i in &indexes {
            let p = &mut self.packages[*i];
            if let Some(s) = status
                && p.status != s
            {
                p.previous_status = std::mem::replace(&mut p.status, s.to_string());
            }
            if let Some(s) = severity {
                p.severity = s.to_string();
            }
        }
        Ok(indexes.len())
    }

    /// Signs the descriptors of custom (`Type=Local`) packages in place with the
    /// certificate `cert_der`; `sign_digest` signs a SHA-256 digest with its key.
    /// Lenovo packages keep their Lenovo signature and are refused.
    pub fn sign(&self, ids: &[String], cert_der: &[u8], sign_digest: &DigestSigner<'_>) -> Result<usize, String> {
        let indexes = self.find(ids)?;
        for &i in &indexes {
            let p = &self.packages[i];
            if !p.kind.eq_ignore_ascii_case("Local") {
                return Err(format!("{}: only custom (Local) packages can be signed; Lenovo packages keep Lenovo's signature", p.id));
            }
        }
        for i in indexes.iter().copied() {
            let p = &self.packages[i];
            let file = self.root.join(p.local_path.trim_start_matches(['\\', '/']).replace('\\', std::path::MAIN_SEPARATOR_STR));
            let bytes = std::fs::read(&file).map_err(|e| format!("{}: {e}", file.display()))?;
            let signed = tu_catalog::sign_package(&bytes, cert_der, sign_digest).map_err(|e| format!("{}: {e}", file.display()))?;
            write_atomic(&file, &signed)?;
        }
        Ok(indexes.len())
    }

    /// Deletes packages (folder and database entry).
    pub fn remove(&mut self, ids: &[String]) -> Result<usize, String> {
        let mut indexes = self.find(ids)?;
        indexes.sort_unstable_by(|a, b| b.cmp(a));
        for i in &indexes {
            let p = self.packages.remove(*i);
            let dir = self.root.join(&p.id);
            if dir.is_dir() {
                std::fs::remove_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
            }
        }
        Ok(indexes.len())
    }

    fn find(&self, ids: &[String]) -> Result<Vec<usize>, String> {
        ids.iter()
            .map(|id| {
                self.packages
                    .iter()
                    .position(|p| p.id.eq_ignore_ascii_case(id))
                    .ok_or_else(|| format!("package {id} is not in the repository"))
            })
            .collect()
    }

    /// Downloads descriptor + all files into `<id>.partial`, verifies them and
    /// renames the folder to `<id>`. Returns the total file size.
    fn download_package(
        &self,
        pkg: &Package,
        descriptor: &[u8],
        file_name: &str,
        base_url: &str,
        http: &dyn Http,
        warnings: &mut Vec<String>,
    ) -> Result<u64, String> {
        let partial = self.root.join(format!("{}.partial", pkg.id));
        let _ = std::fs::remove_dir_all(&partial);
        std::fs::create_dir_all(&partial).map_err(|e| format!("{}: {e}", partial.display()))?;
        let result = (|| {
            std::fs::write(partial.join(file_name), descriptor).map_err(|e| e.to_string())?;
            let mut size = 0;
            for (file, readme) in files_of(pkg) {
                fetch(file, readme, &partial, base_url, http, warnings)?;
                size += file.size;
            }
            let dir = self.root.join(&pkg.id);
            if dir.exists() {
                std::fs::remove_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
            }
            std::fs::rename(&partial, &dir).map_err(|e| format!("{}: {e}", dir.display()))?;
            Ok(size)
        })();
        if result.is_err() {
            let _ = std::fs::remove_dir_all(&partial);
        }
        result
    }

    /// Verifies the files of a package already in the repository and downloads
    /// missing or damaged ones (readme files only when missing).
    fn ensure_files(
        &self,
        pkg: &Package,
        dir: &Path,
        base_url: &str,
        http: &dyn Http,
        log: &mut dyn FnMut(&str),
        warnings: &mut Vec<String>,
    ) -> Result<(), String> {
        for (file, readme) in files_of(pkg) {
            let path = dir.join(&file.name);
            let ok = if readme { path.is_file() } else { tu_install::verify(file, &path, true).is_ok() };
            if !ok {
                log(&format!("repair {} {}", pkg.id, file.name));
                std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
                fetch(file, readme, dir, base_url, http, warnings)?;
            }
        }
        Ok(())
    }
}

/// Packages a Lenovo catalog offers for one machine type + OS (see [`list_catalog`]).
#[derive(Debug, Default)]
pub struct CatalogListing {
    pub packages: Vec<Package>,
    /// Descriptors that could not be read or failed verification.
    pub problems: Vec<String>,
    pub warnings: Vec<String>,
}

/// Lists the packages a Lenovo catalog offers for one machine type + OS, with
/// every descriptor's signature verified. Nothing is written to a repository;
/// pick packages and pass a filter to [`Repository::add_system`].
pub fn list_catalog(mtm4: &str, os: TargetOs, catalog_url: &str, http: &dyn Http) -> Result<CatalogListing, String> {
    let mut l = CatalogListing::default();
    let fetched = fetch_catalog(&mtm4.to_ascii_uppercase(), os, catalog_url, http, &mut l.problems, &mut l.warnings)?;
    l.packages = fetched.into_iter().map(|f| f.pkg).collect();
    Ok(l)
}

/// A verified descriptor from a catalog.
struct Fetched {
    location: String,
    descriptor: Vec<u8>,
    pkg: Package,
}

/// Reads a catalog and downloads + verifies all its descriptors. Unreadable or
/// invalid descriptors go to `problems`; only the catalog itself is fatal.
fn fetch_catalog(
    mtm4: &str,
    os: TargetOs,
    catalog_url: &str,
    http: &dyn Http,
    problems: &mut Vec<String>,
    warnings: &mut Vec<String>,
) -> Result<Vec<Fetched>, String> {
    let base = if catalog_url.ends_with('/') { catalog_url.to_string() } else { format!("{catalog_url}/") };
    let url = format!("{base}{mtm4}_{}.xml", os.catalog_name());
    let catalog = http.get(&url).map_err(|e| format!("{url}: {e}"))?;
    let entries = tu_catalog::parse_catalog(&catalog).map_err(|e| format!("{url}: {e}"))?;
    let mut out = Vec::new();
    for entry in entries {
        let descriptor = match http.get(&entry.location) {
            Ok(b) => b,
            Err(e) => {
                problems.push(format!("{}: {e}", entry.location));
                continue;
            }
        };
        if tu_catalog::check_descriptor_hash(&descriptor, &entry) == HashCheck::Mismatch {
            warnings.push(format!("{}: catalog checksum is stale (signature still verified)", entry.location));
        }
        match tu_catalog::parse_package(&descriptor) {
            Ok((pkg, _signer)) => out.push(Fetched { location: entry.location.clone(), descriptor, pkg }),
            Err(e) => problems.push(format!("{}: {e}", entry.location)),
        }
    }
    Ok(out)
}

/// Upper bound for readme/license downloads, whose recorded size is not enforced.
const README_MAX_BYTES: u64 = 16 * 1024 * 1024;

/// All package files; `true` marks readme/license documents.
fn files_of(pkg: &Package) -> impl Iterator<Item = (&FileEntry, bool)> {
    pkg.files
        .installer
        .iter()
        .map(|f| (f, false))
        .chain(pkg.files.readme.iter().map(|f| (f, true)))
        .chain(pkg.files.external.iter().map(|f| (f, false)))
}

/// Downloads one file. Installers and detection helpers must match the signed
/// size + hash (+ Authenticode). Readme files are documentation that Lenovo
/// updates after signing descriptors; like Thin Installer (`IgnoreRMLicCRCSize`)
/// a mismatch is only reported. They are never executed.
fn fetch(file: &FileEntry, readme: bool, dir: &Path, base_url: &str, http: &dyn Http, warnings: &mut Vec<String>) -> Result<(), String> {
    let dest = dir.join(&file.name);
    let url = format!("{base_url}{}", file.name);
    if readme {
        http.download(&url, &dest, README_MAX_BYTES)?;
        if let Err(e) = tu_install::verify(file, &dest, true) {
            warnings.push(format!("readme differs from the descriptor (kept): {e}"));
        }
        return Ok(());
    }
    http.download(&url, &dest, file.size)?;
    tu_install::verify(file, &dest, true).inspect_err(|_| {
        let _ = std::fs::remove_file(&dest);
    })
}

/// Signs a SHA-256 digest (RSA PKCS#1 v1.5) with the private key of a certificate.
pub type DigestSigner<'a> = dyn Fn(&[u8]) -> Result<Vec<u8>, String> + 'a;

/// Writes `bytes` next to `file` first, then replaces it.
fn write_atomic(file: &Path, bytes: &[u8]) -> Result<(), String> {
    let tmp = file.with_extension("xml.tmp");
    std::fs::write(&tmp, bytes).map_err(|e| format!("{}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, file).map_err(|e| format!("{}: {e}", file.display()))
}

pub fn severity_name(s: Severity) -> &'static str {
    match s {
        Severity::Critical => "Critical",
        Severity::Recommended => "Recommended",
        Severity::Optional => "Optional",
        Severity::Other(_) => "Default",
    }
}

#[cfg(test)]
mod tests;
