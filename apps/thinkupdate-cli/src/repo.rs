//! `thinkupdate repo`: Update Retriever replacement.

use crate::OsArg;
use crate::config::{Config, Repository as RepoConfig};
use crate::install::Search;
use std::path::PathBuf;
use tu_catalog::Package;
use tu_repo::{LENOVO_CATALOG_URL, TargetOs, UreqHttp};
use tu_retriever::{Repository, STATUSES};

#[derive(clap::Args)]
pub struct RepoArgs {
    #[command(subcommand)]
    command: RepoCommand,
}

#[derive(clap::Subcommand)]
enum RepoCommand {
    /// Download the packages for machine types into a repository (created if missing).
    Add {
        /// Repository folder (local or UNC).
        path: PathBuf,
        /// Machine types, e.g. 21V8,20KH.
        #[arg(long, value_delimiter = ',', required = true)]
        mtm: Vec<String>,
        /// Operating systems.
        #[arg(long, value_enum, value_delimiter = ',', default_values_t = [OsArg::Win11])]
        os: Vec<OsArg>,
        #[command(flatten)]
        filter: FilterArgs,
    },
    /// Add new packages for every machine type and OS already in the repository.
    Refresh {
        path: PathBuf,
        #[command(flatten)]
        filter: FilterArgs,
    },
    /// List the packages in the repository.
    List {
        path: PathBuf,
        /// Only packages for this machine type.
        #[arg(long)]
        mtm: Option<String>,
    },
    /// Change status and/or severity of packages.
    Set {
        path: PathBuf,
        #[arg(long = "package", value_delimiter = ',', required = true, value_name = "ID")]
        packages: Vec<String>,
        /// Active, Archived, Test, Draft, Hidden, Default.
        #[arg(long)]
        status: Option<String>,
        /// Critical, Recommended, Optional, Default.
        #[arg(long)]
        severity: Option<String>,
    },
    /// Delete packages from the repository (folder and database entry).
    Remove {
        path: PathBuf,
        #[arg(long = "package", value_delimiter = ',', required = true, value_name = "ID")]
        packages: Vec<String>,
    },
}

#[derive(clap::Args)]
struct FilterArgs {
    /// Severity: C = critical, R = critical + recommended, A = all.
    #[arg(long, value_enum, ignore_case = true, default_value_t = Search::A)]
    search: Search,
    /// Package types: 1 application, 2 driver, 3 BIOS, 4 firmware.
    #[arg(long, value_delimiter = ',', default_values_t = [1u8, 2, 3, 4])]
    package_types: Vec<u8>,
    /// Status given to newly added packages (Active, Test, ...).
    #[arg(long, default_value = "Active")]
    status: String,
    /// Configuration file (for the Lenovo catalog URL).
    #[arg(long, value_name = "FILE")]
    config: Option<PathBuf>,
}

pub fn run(args: &RepoArgs) -> Result<i32, String> {
    match &args.command {
        RepoCommand::Add { path, mtm, os, filter } => {
            let mut systems = Vec::new();
            for m in mtm {
                let m4: String = m.trim().chars().take(4).collect::<String>().to_ascii_uppercase();
                if m4.len() != 4 || !m4.chars().all(|c| c.is_ascii_alphanumeric()) {
                    return Err(format!("invalid machine type {m:?}"));
                }
                for o in os {
                    systems.push((m4.clone(), TargetOs::from(*o)));
                }
            }
            add(path, &systems, filter)
        }
        RepoCommand::Refresh { path, filter } => {
            let systems = Repository::open(path)?.systems();
            if systems.is_empty() {
                return Err("the repository has no Windows 10/11 systems; use `repo add` first".into());
            }
            add(path, &systems, filter)
        }
        RepoCommand::List { path, mtm } => list(path, mtm.as_deref()),
        RepoCommand::Set { path, packages, status, severity } => {
            let mut repo = Repository::open(path)?;
            let n = repo.set(packages, status.as_deref(), severity.as_deref())?;
            repo.save()?;
            println!("{n} package(s) updated.");
            Ok(0)
        }
        RepoCommand::Remove { path, packages } => {
            let mut repo = Repository::open(path)?;
            let n = repo.remove(packages)?;
            repo.save()?;
            println!("{n} package(s) removed.");
            Ok(0)
        }
    }
}

fn add(path: &std::path::Path, systems: &[(String, TargetOs)], filter: &FilterArgs) -> Result<i32, String> {
    if !STATUSES.contains(&filter.status.as_str()) {
        return Err(format!("invalid status {:?}; expected one of {STATUSES:?}", filter.status));
    }
    let (config, _) = Config::load(filter.config.as_deref())?;
    let catalog_url = config
        .repositories
        .iter()
        .find_map(|r| match r {
            RepoConfig::Lenovo { catalog_url } => Some(catalog_url.clone()),
            RepoConfig::Folder { .. } => None,
        })
        .unwrap_or_else(|| LENOVO_CATALOG_URL.to_string());
    let accepts = |p: &Package| filter.search.accepts(p.severity) && filter.package_types.contains(&p.package_type.0);

    let mut repo = Repository::open(path)?;
    let http = UreqHttp::new();
    let mut problems = 0;
    println!("Repository: {}", repo.root().display());
    for (mtm, os) in systems {
        println!("\n{mtm} {}", os.catalog_name());
        match repo.add_system(mtm, *os, &catalog_url, &accepts, &filter.status, &http, &mut |l| println!("  {l}")) {
            Ok(r) => {
                for w in &r.warnings {
                    eprintln!("  warning: {w}");
                }
                for p in &r.problems {
                    eprintln!("  problem: {p}");
                }
                problems += r.problems.len();
                println!(
                    "  {} added, {} linked, {} already present, {} filtered, {} failed",
                    r.added.len(),
                    r.linked.len(),
                    r.unchanged,
                    r.filtered,
                    r.problems.len()
                );
            }
            Err(e) => {
                eprintln!("  problem: {e}");
                problems += 1;
            }
        }
        // Save after each system so an interruption keeps completed work.
        repo.save()?;
    }
    println!("\n{} packages in the repository.", repo.packages().len());
    Ok(if problems > 0 { 1 } else { 0 })
}

fn list(path: &std::path::Path, mtm: Option<&str>) -> Result<i32, String> {
    let repo = Repository::open(path)?;
    let mut packages: Vec<_> =
        repo.packages().iter().filter(|p| mtm.is_none_or(|m| p.systems.iter().any(|(s, _)| s.eq_ignore_ascii_case(m)))).collect();
    packages.sort_by(|a, b| a.id.cmp(&b.id));
    println!("{:<22} {:<16} {:<9} {:<12} {:<10} {:<24} DESCRIPTION", "ID", "VERSION", "STATUS", "SEVERITY", "RELEASED", "SYSTEMS");
    for p in &packages {
        let systems: Vec<String> =
            p.systems.iter().map(|(m, o)| format!("{m}/{}", o.trim_start_matches("Windows ").replace(' ', ""))).collect();
        println!(
            "{:<22} {:<16} {:<9} {:<12} {:<10} {:<24} {}",
            p.id,
            p.version,
            p.status,
            p.severity,
            p.release_date,
            systems.join(","),
            p.description
        );
    }
    println!("\n{} packages", packages.len());
    Ok(0)
}
