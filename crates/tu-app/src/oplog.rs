//! Operation logs in `data_dir\logs\<category>\<UTC>_<operation>.log`, one file
//! per scan, install, repository job or BIOS change.

use std::io::Write;
use std::path::{Path, PathBuf};
use tu_detect::{Assessment, Status};
use tu_install::history;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Category {
    /// Scans (why a package is applicable/installed) and installs.
    #[default]
    Updates,
    Repository,
    Bios,
}

impl Category {
    pub const ALL: [Category; 3] = [Category::Updates, Category::Repository, Category::Bios];

    pub fn name(self) -> &'static str {
        match self {
            Category::Updates => "Updates",
            Category::Repository => "Repository",
            Category::Bios => "BIOS",
        }
    }

    pub fn dir(self, data_dir: &Path) -> PathBuf {
        data_dir.join("logs").join(self.name().to_ascii_lowercase())
    }
}

/// A log file. Logging never fails the operation: without a file, lines are dropped.
pub struct OpLog {
    file: Option<std::fs::File>,
    path: Option<PathBuf>,
}

impl OpLog {
    pub fn create(data_dir: &Path, category: Category, operation: &str) -> Self {
        let dir = category.dir(data_dir);
        let stamp: String = history::utc_now().chars().filter(char::is_ascii_digit).collect();
        let name: String =
            operation.to_ascii_lowercase().chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '-' }).collect();
        let _ = std::fs::create_dir_all(&dir);
        // Several operations can start within the same second.
        let opened = (1..100).find_map(|n| {
            let suffix = if n == 1 { String::new() } else { format!("-{n}") };
            let path = dir.join(format!("{stamp}_{name}{suffix}.log"));
            std::fs::OpenOptions::new().write(true).create_new(true).open(&path).ok().map(|f| (f, path))
        });
        let (file, path) = opened.unzip();
        let mut log = Self { file, path };
        log.line(&format!("ThinkUpdate {} {operation}, {}", env!("CARGO_PKG_VERSION"), history::utc_now()));
        log
    }

    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    pub fn line(&mut self, text: &str) {
        if let Some(f) = &mut self.file
            && writeln!(f, "{text}").is_err()
        {
            self.file = None;
        }
    }
}

/// Log files of a category, newest first.
pub fn list(data_dir: &Path, category: Category) -> Vec<PathBuf> {
    let mut dirs = vec![category.dir(data_dir)];
    if category == Category::Updates {
        // Install logs written by versions before 0.2.7.
        dirs.push(data_dir.join("logs"));
    }
    let mut files: Vec<PathBuf> = dirs
        .iter()
        .filter_map(|d| std::fs::read_dir(d).ok())
        .flat_map(|entries| entries.flatten().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|e| e.eq_ignore_ascii_case("log")) && p.is_file())
        .collect();
    // Names carry the UTC stamp, either first or after `install_`.
    let key = |p: &PathBuf| p.file_name().map(|n| n.to_string_lossy().trim_start_matches("install_").to_string());
    files.sort_by_key(|p| std::cmp::Reverse(key(p)));
    files
}

/// Why a package got its status, in one sentence.
pub fn reason(status: Status) -> &'static str {
    match status {
        Status::Installed => "Installed: the DetectInstall rule is true on this machine.",
        Status::Applicable => "Applicable: not installed (DetectInstall false) and the Dependencies rule is true.",
        Status::NotApplicable => "Not applicable: not installed and the Dependencies rule is false.",
    }
}

/// One block (ending with an empty line) explaining the assessment of a package.
pub fn assessment(log: &mut OpLog, id: &str, version: &str, title: &str, source: &str, a: &Assessment) {
    log.line(&format!("[{id}] {version} - {title}"));
    log.line(&format!("source: {source}"));
    log.line(&format!("{} Severity: {}.", reason(a.status), crate::severity_name(a.severity)));
    for t in &a.trace {
        log.line(&format!("  {t}"));
    }
    log.line("");
}
