//! `thinkupdate.toml`: where to look for updates.
//!
//! Lookup order: `--config <file>`, then `thinkupdate.toml` next to the
//! executable (portable, like Thin Installer), then built-in defaults
//! (Lenovo online catalog only).

use serde::Deserialize;
use std::path::{Path, PathBuf};
use tu_repo::{LENOVO_CATALOG_URL, Source};

pub const FILE_NAME: &str = "thinkupdate.toml";

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Folder for logs, install history and (by default) the work folder.
    /// Default `%ProgramData%\ThinkUpdate`.
    #[serde(default)]
    pub data_dir: Option<PathBuf>,
    /// Working folder for downloads and extraction (default
    /// `%ProgramData%\ThinkUpdate\work`). Must not contain spaces.
    #[serde(default)]
    pub work_dir: Option<PathBuf>,
    /// Update sources, searched in order; the first one providing a package wins.
    #[serde(default, rename = "repository")]
    pub repositories: Vec<Repository>,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum Repository {
    /// Lenovo online catalog.
    Lenovo {
        #[serde(default = "default_catalog_url")]
        catalog_url: String,
    },
    /// Local or UNC folder in Thin Installer / Update Retriever layout.
    Folder {
        path: PathBuf,
        /// Update Retriever statuses to accept when the folder has database.xml.
        #[serde(default = "default_statuses")]
        statuses: Vec<String>,
        /// Accept custom (Type=Local) packages without a Lenovo signature.
        /// Only the file hashes are checked: whoever can write to the
        /// repository can run code on the clients. Default false.
        #[serde(default)]
        allow_unsigned_local: bool,
        /// SHA-1 thumbprints of certificates trusted to sign custom packages
        /// (`thinkupdate repo sign`). Signed custom packages are accepted
        /// without `allow_unsigned_local`; a bad signature is always rejected.
        #[serde(default)]
        trusted_signers: Vec<String>,
    },
}

fn default_catalog_url() -> String {
    LENOVO_CATALOG_URL.to_string()
}

fn default_statuses() -> Vec<String> {
    vec!["Active".to_string()]
}

impl Config {
    pub fn data_dir(&self) -> PathBuf {
        self.data_dir.clone().unwrap_or_else(|| {
            let base = std::env::var_os("ProgramData").unwrap_or_else(|| r"C:\ProgramData".into());
            PathBuf::from(base).join("ThinkUpdate")
        })
    }

    pub fn work_dir(&self) -> PathBuf {
        self.work_dir.clone().unwrap_or_else(|| self.data_dir().join("work"))
    }

    /// Loads the configuration; `explicit` must exist when given.
    pub fn load(explicit: Option<&Path>) -> Result<(Self, Option<PathBuf>), String> {
        let path = match explicit {
            Some(p) => Some(p.to_path_buf()),
            None => std::env::current_exe()
                .ok()
                .and_then(|exe| exe.parent().map(|d| d.join(FILE_NAME)))
                .filter(|p| p.is_file()),
        };
        let Some(path) = path else { return Ok((Self::default(), None)) };
        let text = std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let config = Self::parse(&text).map_err(|e| format!("{}: {e}", path.display()))?;
        Ok((config, Some(path)))
    }

    pub fn parse(text: &str) -> Result<Self, String> {
        let config: Self = toml::from_str(text).map_err(|e| e.to_string())?;
        for repo in &config.repositories {
            if let Repository::Lenovo { catalog_url } = repo
                && !catalog_url.starts_with("https://")
            {
                return Err(format!("catalog_url must use https: {catalog_url}"));
            }
        }
        Ok(config)
    }

    /// Lenovo catalog URL: the first `lenovo` repository, else the default.
    pub fn catalog_url(&self) -> String {
        self.repositories
            .iter()
            .find_map(|r| match r {
                Repository::Lenovo { catalog_url } => Some(catalog_url.clone()),
                Repository::Folder { .. } => None,
            })
            .unwrap_or_else(default_catalog_url)
    }

    /// Effective sources (defaults to the Lenovo catalog when none are configured).
    pub fn sources(&self) -> Vec<Source> {
        if self.repositories.is_empty() {
            return vec![Source::Lenovo { catalog_url: default_catalog_url() }];
        }
        self.repositories.iter().map(Repository::to_source).collect()
    }
}

impl Repository {
    pub fn to_source(&self) -> Source {
        match self {
            Repository::Lenovo { catalog_url } => Source::Lenovo { catalog_url: catalog_url.clone() },
            Repository::Folder { path, statuses, allow_unsigned_local, trusted_signers } => Source::Folder {
                path: path.clone(),
                statuses: statuses.clone(),
                allow_local: *allow_unsigned_local,
                trusted_signers: trusted_signers.clone(),
            },
        }
    }

    /// `--repository` value: `lenovo` or a folder path (Thin Installer `-repository`).
    pub fn from_arg(arg: &str) -> Self {
        if arg.eq_ignore_ascii_case("lenovo") {
            Repository::Lenovo { catalog_url: default_catalog_url() }
        } else {
            Repository::Folder { path: PathBuf::from(arg), statuses: default_statuses(), allow_unsigned_local: false, trusted_signers: vec![] }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_example_config() {
        let text = include_str!("../../../apps/thinkupdate-cli/thinkupdate.toml.example");
        let config = Config::parse(text).unwrap();
        assert_eq!(
            config.repositories,
            vec![
                Repository::Folder {
                    path: r"\\server\share\ThinkRepo".into(),
                    statuses: vec!["Active".into()],
                    allow_unsigned_local: false,
                    trusted_signers: vec![]
                },
                Repository::Lenovo { catalog_url: LENOVO_CATALOG_URL.into() },
            ]
        );
    }

    #[test]
    fn defaults_to_lenovo_and_rejects_bad_input() {
        assert_eq!(Config::parse("").unwrap().sources(), vec![Source::Lenovo { catalog_url: LENOVO_CATALOG_URL.into() }]);
        assert!(Config::parse("[[repository]]\ntype = \"ftp\"").is_err());
        assert!(Config::parse("[[repository]]\ntype = \"lenovo\"\ncatalog_url = \"http://x/\"").is_err());
        assert!(Config::parse("[[repository]]\ntype = \"folder\"").is_err(), "path is required");
        assert!(Config::parse("unknown = 1").is_err());
        let c = Config::parse("[[repository]]\ntype = \"folder\"\npath = 'D:\\repo'\nstatuses = [\"Active\", \"Test\"]").unwrap();
        assert_eq!(
            c.sources(),
            vec![Source::Folder { path: r"D:\repo".into(), statuses: vec!["Active".into(), "Test".into()], allow_local: false, trusted_signers: vec![] }]
        );
        let local = Config::parse("[[repository]]\ntype = \"folder\"\npath = 'D:\\repo'\nallow_unsigned_local = true").unwrap();
        assert!(matches!(&local.sources()[0], Source::Folder { allow_local: true, .. }));
        let signed =
            Config::parse("[[repository]]\ntype = \"folder\"\npath = 'D:\\repo'\ntrusted_signers = [\"EC77FC73\"]").unwrap();
        assert!(matches!(&signed.sources()[0], Source::Folder { trusted_signers, .. } if trusted_signers == &["EC77FC73"]));
    }

    #[test]
    fn repository_argument() {
        assert!(matches!(Repository::from_arg("LENOVO"), Repository::Lenovo { .. }));
        assert!(matches!(Repository::from_arg(r"C:\repo"), Repository::Folder { .. }));
    }
}
