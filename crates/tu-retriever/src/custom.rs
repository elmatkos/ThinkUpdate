//! Custom packages: descriptor generation from a simple specification and
//! adding them to a repository as `Type=Local`.
//!
//! The generated descriptor uses the Lenovo format, so ThinkUpdate evaluates
//! and installs it like any other package. It is unsigned until signed with
//! [`Repository::sign`](crate::Repository::sign).

use crate::{Repository, severity_name, write_atomic};
use std::path::{Path, PathBuf};
use tu_catalog::{Condition, InstallKind, Package, Rule, Severity, VersionBound, VersionSpec};
use tu_repo::TargetOs;
use tu_repo::database::{self, DbPackage};

/// Specification of a custom package (what the GUI wizard edits).
#[derive(Debug, Clone, PartialEq)]
pub struct CustomPackage {
    /// Package id, also the folder name: letters, digits, `_`, `-`, `.`.
    pub id: String,
    pub title: String,
    pub version: String,
    pub vendor: String,
    /// `YYYY-MM-DD`.
    pub release_date: String,
    pub severity: Severity,
    /// 1 application, 2 driver, 3 BIOS, 4 firmware.
    pub package_type: u8,
    /// 0 none, 1 package restarts, 3 restart required, 4 shutdown, 5 delayed forced restart.
    pub reboot: u8,
    /// Files of the package. Paths outside the package folder are copied into it.
    pub files: Vec<PathBuf>,
    /// Optional extraction step run before the install command.
    pub extract_command: Option<String>,
    /// Command line; `%PACKAGEPATH%` is the folder with the package files.
    pub install_command: String,
    pub success_codes: Vec<i64>,
    /// How to tell that the package is already installed.
    pub detection: Detection,
    /// Machine types (MTM4) and operating systems the package is offered for.
    pub systems: Vec<(String, TargetOs)>,
}

/// "Already installed" rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Detection {
    /// Never reported as installed (always offered while applicable).
    None,
    /// Registry value is at least `min_version` (e.g. `DisplayVersion` of an uninstall key).
    RegistryVersion { key: String, value_name: String, min_version: String },
    /// File version is at least `min_version`; `%WINDOWS%`, `%PROGRAMFILES%` work.
    FileVersion { file: String, min_version: String },
    /// File exists.
    FileExists(String),
    /// Registry key exists.
    RegistryKey(String),
}

impl Default for CustomPackage {
    fn default() -> Self {
        Self {
            id: String::new(),
            title: String::new(),
            version: "1.0.0".into(),
            vendor: String::new(),
            release_date: String::new(),
            severity: Severity::Recommended,
            package_type: 1,
            reboot: 0,
            files: Vec::new(),
            extract_command: None,
            install_command: String::new(),
            success_codes: vec![0, 3010],
            detection: Detection::None,
            systems: Vec::new(),
        }
    }
}

impl CustomPackage {
    /// Checks the specification; returns all problems found.
    pub fn validate(&self) -> Vec<String> {
        let mut e = Vec::new();
        if self.id.is_empty() || !self.id.chars().all(|c| c.is_ascii_alphanumeric() || "_-.".contains(c)) {
            e.push("id: letters, digits, '_', '-', '.' only".into());
        }
        if self.title.trim().is_empty() {
            e.push("title is required".into());
        }
        if self.version.trim().is_empty() {
            e.push("version is required".into());
        }
        if !is_iso_date(&self.release_date) {
            e.push("release date must be YYYY-MM-DD".into());
        }
        if !(1..=4).contains(&self.package_type) {
            e.push("package type must be 1-4".into());
        }
        if ![0, 1, 3, 4, 5].contains(&self.reboot) {
            e.push("reboot type must be 0, 1, 3, 4 or 5".into());
        }
        if self.files.is_empty() {
            e.push("at least one file is required".into());
        }
        let mut names: Vec<String> = self.files.iter().map(|f| file_name(f).to_ascii_lowercase()).collect();
        names.sort();
        if names.windows(2).any(|w| w[0] == w[1]) {
            e.push("two files have the same name".into());
        }
        if self.install_command.trim().is_empty() {
            e.push("install command is required".into());
        }
        if self.success_codes.is_empty() {
            e.push("at least one success exit code is required".into());
        }
        if self.systems.is_empty() {
            e.push("at least one machine type is required".into());
        }
        match &self.detection {
            Detection::RegistryVersion { key, value_name, min_version } => {
                if key.trim().is_empty() || value_name.trim().is_empty() || min_version.trim().is_empty() {
                    e.push("registry detection needs key, value name and version".into());
                }
            }
            Detection::FileVersion { file, min_version } => {
                if file.trim().is_empty() || min_version.trim().is_empty() {
                    e.push("file version detection needs file and version".into());
                }
            }
            Detection::FileExists(s) | Detection::RegistryKey(s) if s.trim().is_empty() => {
                e.push("detection path is required".into());
            }
            _ => {}
        }
        e
    }

    /// Descriptor XML; `files` are (name, SHA-256 uppercase hex, size) in order.
    pub fn descriptor_xml(&self, files: &[(String, String, u64)]) -> String {
        let mut x = String::from("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n");
        x += &format!(
            "<Package name=\"{}\" id=\"{}\" version=\"{}\" hide=\"False\">\n",
            esc(&self.id),
            esc(&self.id),
            esc(&self.version)
        );
        x += &format!("  <Title default=\"EN\">\n    <Desc id=\"EN\">{}</Desc>\n  </Title>\n", esc(&self.title));
        x += &format!("  <Severity type=\"{}\" />\n", severity_code(self.severity));
        x += &format!("  <Vendor>{}</Vendor>\n", esc(&self.vendor));
        if let Some(cmd) = self.extract_command.as_deref().filter(|c| !c.trim().is_empty()) {
            x += &format!("  <ExtractCommand>{}</ExtractCommand>\n", esc(cmd));
        }
        x += &format!("  <ReleaseDate>{}</ReleaseDate>\n", esc(&self.release_date));
        x += &format!("  <DiskSpaceNeeded>{}</DiskSpaceNeeded>\n", files.iter().map(|f| f.2).sum::<u64>() * 2);
        x += &format!("  <Reboot type=\"{}\" />\n", self.reboot);
        x += &format!("  <PackageType type=\"{}\" />\n", self.package_type);
        let rc: Vec<String> = self.success_codes.iter().map(i64::to_string).collect();
        x += &format!(
            "  <Install rc=\"{}\" type=\"cmd\" default=\"EN\">\n    <Cmdline id=\"EN\">{}</Cmdline>\n  </Install>\n",
            rc.join(","),
            esc(&self.install_command)
        );
        if let Some(rule) = detection_xml(&self.detection) {
            x += &format!("  <DetectInstall>\n{rule}  </DetectInstall>\n");
        }
        let mut oses: Vec<&str> = self.systems.iter().map(|(_, os)| os_token(*os)).collect();
        oses.sort_unstable();
        oses.dedup();
        x += "  <Dependencies>\n    <_OS>\n";
        for os in oses {
            x += &format!("      <OS>{os}</OS>\n");
        }
        x += "    </_OS>\n  </Dependencies>\n  <Files>\n    <Installer>\n";
        for (name, hash, size) in files {
            x += &format!(
                "      <File>\n        <Name>{}</Name>\n        <CRC>{hash}</CRC>\n        <Size>{size}</Size>\n      </File>\n",
                esc(name)
            );
        }
        x += "    </Installer>\n  </Files>\n</Package>\n";
        x
    }

    /// Specification of an existing package (to edit it in the wizard).
    /// Rules other than the simple detections above are reported as an error.
    pub fn from_package(pkg: &Package, dir: &Path, systems: &[(String, String)]) -> Result<Self, String> {
        let InstallKind::Cmd { command_line, .. } = &pkg.install.kind else {
            return Err("INF installs cannot be edited".into());
        };
        let detection = match &pkg.detect_install {
            None => Detection::None,
            Some(Rule::Condition(c)) => match c {
                Condition::RegistryKeyValue { key, value_name, version: Some(v), .. } => Detection::RegistryVersion {
                    key: key.clone(),
                    value_name: value_name.clone(),
                    min_version: min_of(v)?,
                },
                Condition::FileVersion { file, version } => {
                    Detection::FileVersion { file: file.clone(), min_version: min_of(version)? }
                }
                Condition::FileExists(f) => Detection::FileExists(f.clone()),
                Condition::RegistryKey(k) => Detection::RegistryKey(k.clone()),
                other => return Err(format!("detection rule {other:?} cannot be edited")),
            },
            Some(_) => return Err("combined detection rules cannot be edited".into()),
        };
        let systems = systems
            .iter()
            .filter_map(|(m, o)| match o.as_str() {
                "Windows 10" => Some((m.clone(), TargetOs::Win10)),
                "Windows 11" => Some((m.clone(), TargetOs::Win11)),
                _ => None,
            })
            .collect();
        Ok(Self {
            id: pkg.id.clone(),
            title: pkg.title.clone(),
            version: pkg.version.clone(),
            vendor: pkg.vendor.clone(),
            release_date: pkg.release_date.clone().unwrap_or_default(),
            severity: pkg.severity,
            package_type: pkg.package_type.0,
            reboot: pkg.reboot.0,
            files: pkg.files.installer.iter().map(|f| dir.join(&f.name)).collect(),
            extract_command: pkg.extract_command.clone(),
            install_command: command_line.clone(),
            success_codes: pkg.install.success_codes.clone(),
            detection,
            systems,
        })
    }
}

impl Repository {
    /// Adds or replaces the custom package `spec` (Type=Local): copies its files
    /// into `<repo>\<id>\`, writes the unsigned descriptor and the database
    /// entry. Call [`Repository::save`] afterwards. Replacing a Lenovo package
    /// is refused.
    pub fn add_custom(&mut self, spec: &CustomPackage, status: &str) -> Result<(), String> {
        let problems = spec.validate();
        if !problems.is_empty() {
            return Err(problems.join("; "));
        }
        if !crate::STATUSES.iter().any(|s| s.eq_ignore_ascii_case(status)) {
            return Err(format!("unknown status {status}"));
        }
        let existing = self.packages.iter().position(|p| p.id.eq_ignore_ascii_case(&spec.id));
        if let Some(i) = existing
            && !self.packages[i].kind.eq_ignore_ascii_case("Local")
        {
            return Err(format!("{} is a Lenovo package and cannot be replaced", spec.id));
        }
        let dir = self.root.join(&spec.id);
        std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        let mut entries = Vec::new();
        for src in &spec.files {
            let name = file_name(src);
            let dest = dir.join(&name);
            if !same_file(src, &dest) {
                std::fs::copy(src, &dest).map_err(|e| format!("{} -> {}: {e}", src.display(), dest.display()))?;
            }
            let bytes = std::fs::read(&dest).map_err(|e| format!("{}: {e}", dest.display()))?;
            entries.push((name, tu_catalog::sha256_hex(&bytes), bytes.len() as u64));
        }
        let file_name = format!("{}_2_.xml", spec.id);
        write_atomic(&dir.join(&file_name), spec.descriptor_xml(&entries).as_bytes())?;

        let entry = DbPackage {
            id: spec.id.clone(),
            name: spec.title.clone(),
            description: spec.title.clone(),
            file_name: file_name.clone(),
            version: spec.version.clone(),
            release_date: database::release_date(&spec.release_date),
            size: entries.iter().map(|e| e.2).sum(),
            url: String::new(),
            mode: String::new(),
            kind: "Local".into(),
            status: status.into(),
            previous_status: "None".into(),
            local_path: format!("\\{}\\{file_name}", spec.id),
            severity: severity_name(spec.severity).into(),
            display_license: "NotDisplay".into(),
            systems: spec.systems.iter().map(|(m, o)| (m.to_ascii_uppercase(), o.database_name().into())).collect(),
        };
        match existing {
            Some(i) => {
                let old = std::mem::replace(&mut self.packages[i], entry);
                self.packages[i].status = old.status;
                self.packages[i].previous_status = old.previous_status;
            }
            None => self.packages.push(entry),
        }
        Ok(())
    }

    /// Path of a package's descriptor file.
    pub fn descriptor_path(&self, p: &DbPackage) -> PathBuf {
        self.root.join(p.local_path.trim_start_matches(['\\', '/']).replace('\\', std::path::MAIN_SEPARATOR_STR))
    }
}

fn file_name(p: &Path) -> String {
    p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()
}

fn same_file(a: &Path, b: &Path) -> bool {
    match (a.canonicalize(), b.canonicalize()) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

fn is_iso_date(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 10
        && b[4] == b'-'
        && b[7] == b'-'
        && b.iter().enumerate().all(|(i, c)| i == 4 || i == 7 || c.is_ascii_digit())
}

fn severity_code(s: Severity) -> u8 {
    match s {
        Severity::Critical => 1,
        Severity::Recommended => 2,
        Severity::Optional => 3,
        Severity::Other(n) => n,
    }
}

fn os_token(os: TargetOs) -> &'static str {
    match os {
        TargetOs::Win10 => "WIN10",
        TargetOs::Win11 => "WIN11",
    }
}

fn min_of(v: &VersionSpec) -> Result<String, String> {
    match &v.kind {
        VersionBound::Range { min: Some(m), max: None } => Ok(m.clone()),
        other => Err(format!("version rule {other:?} cannot be edited (only 'at least')")),
    }
}

fn detection_xml(d: &Detection) -> Option<String> {
    Some(match d {
        Detection::None => return None,
        Detection::RegistryVersion { key, value_name, min_version } => format!(
            "    <_RegistryKeyValue type=\"REG_SZ\">\n      <Key>{}</Key>\n      <KeyName>{}</KeyName>\n      <Version>{}^</Version>\n    </_RegistryKeyValue>\n",
            esc(key),
            esc(value_name),
            esc(min_version)
        ),
        Detection::FileVersion { file, min_version } => format!(
            "    <_FileVersion>\n      <File>{}</File>\n      <Version>{}^</Version>\n    </_FileVersion>\n",
            esc(file),
            esc(min_version)
        ),
        Detection::FileExists(f) => format!("    <_FileExists>{}</_FileExists>\n", esc(f)),
        Detection::RegistryKey(k) => format!("    <_RegistryKey>\n      <Key>{}</Key>\n    </_RegistryKey>\n", esc(k)),
    })
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}
