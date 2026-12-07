//! `thinkupdate repo`: Update Retriever replacement.

use crate::OsArg;
use tu_app::config::Config;
use tu_app::oplog::{Category, OpLog};
use crate::install::Search;
use std::path::PathBuf;
use tu_catalog::Package;
use tu_repo::{TargetOs, UreqHttp};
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
        /// Afterwards archive packages Lenovo no longer offers (like `repo prune`).
        #[arg(long)]
        prune: bool,
    },
    /// Archive (or delete) packages that Lenovo no longer offers for any of their systems.
    Prune {
        path: PathBuf,
        /// Delete the packages instead of setting their status to Archived.
        #[arg(long)]
        delete: bool,
        /// Only show what would change.
        #[arg(long)]
        dry_run: bool,
        /// Configuration file (for the Lenovo catalog URL).
        #[arg(long, value_name = "FILE")]
        config: Option<PathBuf>,
    },
    /// Create a Windows scheduled task (SYSTEM) that runs `repo refresh --prune`.
    Schedule {
        path: PathBuf,
        #[arg(long, value_enum, default_value_t = Every::Weekly)]
        every: Every,
        /// Day for weekly runs: MON..SUN.
        #[arg(long, default_value = "SUN")]
        day: String,
        /// Start time HH:MM (24 h).
        #[arg(long, default_value = "03:00")]
        time: String,
        /// Configuration file passed to the scheduled run.
        #[arg(long, value_name = "FILE")]
        config: Option<PathBuf>,
    },
    /// Delete the scheduled task created by `repo schedule`.
    Unschedule { path: PathBuf },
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
    /// Sign custom (Local) packages with your code-signing certificate from
    /// CurrentUser\My; clients trust it via `trusted_signers` in thinkupdate.toml.
    Sign {
        path: PathBuf,
        #[arg(long = "package", value_delimiter = ',', required = true, value_name = "ID")]
        packages: Vec<String>,
        /// SHA-1 thumbprint of the certificate.
        #[arg(long, value_name = "THUMBPRINT")]
        cert: String,
    },
    /// Delete packages from the repository (folder and database entry).
    Remove {
        path: PathBuf,
        #[arg(long = "package", value_delimiter = ',', required = true, value_name = "ID")]
        packages: Vec<String>,
    },
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum Every {
    Daily,
    Weekly,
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
                let m4 = tu_app::parse_mtm4(m)?;
                for o in os {
                    systems.push((m4.clone(), TargetOs::from(*o)));
                }
            }
            add(path, &systems, filter)
        }
        RepoCommand::Refresh { path, filter, prune: do_prune } => {
            let systems = Repository::open(path)?.systems();
            if systems.is_empty() {
                return Err("the repository has no Windows 10/11 systems; use `repo add` first".into());
            }
            let added = add(path, &systems, filter)?;
            let pruned = if *do_prune { prune(path, false, false, filter.config.as_deref())? } else { 0 };
            Ok(added.max(pruned))
        }
        RepoCommand::Prune { path, delete, dry_run, config } => prune(path, *delete, *dry_run, config.as_deref()),
        RepoCommand::Schedule { path, every, day, time, config } => schedule(path, *every, day, time, config.as_deref()),
        RepoCommand::Unschedule { path } => {
            let name = task_name(path);
            run_schtasks(&["/Delete", "/TN", &name, "/F"])?;
            println!("Scheduled task {name} deleted.");
            Ok(0)
        }
        RepoCommand::List { path, mtm } => list(path, mtm.as_deref()),
        RepoCommand::Set { path, packages, status, severity } => {
            let mut repo = Repository::open(path)?;
            let n = repo.set(packages, status.as_deref(), severity.as_deref())?;
            repo.save()?;
            println!("{n} package(s) updated.");
            Ok(0)
        }
        RepoCommand::Sign { path, packages, cert } => {
            let repo = Repository::open(path)?;
            let cert = tu_platform::StoreCertificate::open(cert)?;
            let der = cert.der();
            let n = repo.sign(packages, &der, &|digest| cert.sign_sha256(digest))?;
            println!("{n} package(s) signed. Clients need in their folder repository:");
            println!("  trusted_signers = [\"{}\"]", tu_catalog::cert_thumbprint(&der));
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
    let catalog_url = catalog_url(filter.config.as_deref())?;
    let accepts = |p: &Package| filter.search.accepts(p.severity) && filter.package_types.contains(&p.package_type.0);

    let mut repo = Repository::open(path)?;
    let http = UreqHttp::new();
    let mut problems = 0;
    let mut log = repo_log(filter.config.as_deref(), "add", path);
    log.line(&format!("catalog: {catalog_url}, new packages get status {}", filter.status));
    println!("Repository: {}", repo.root().display());
    for (mtm, os) in systems {
        println!("\n{mtm} {}", os.catalog_name());
        log.line(&format!("{mtm} {}", os.catalog_name()));
        let mut progress = |l: &str| {
            println!("  {l}");
            log.line(&format!("  {l}"));
        };
        match repo.add_system(mtm, *os, &catalog_url, &accepts, &filter.status, &http, &mut progress) {
            Ok(r) => {
                for w in &r.warnings {
                    eprintln!("  warning: {w}");
                    log.line(&format!("  warning: {w}"));
                }
                for p in &r.problems {
                    eprintln!("  problem: {p}");
                    log.line(&format!("  problem: {p}"));
                }
                problems += r.problems.len();
                log.line(&format!("  added: {}; linked: {}", r.added.join(", "), r.linked.join(", ")));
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
                log.line(&format!("  problem: {e}"));
                problems += 1;
            }
        }
        // Save after each system so an interruption keeps completed work.
        repo.save()?;
    }
    println!("\n{} packages in the repository.", repo.packages().len());
    Ok(if problems > 0 { 1 } else { 0 })
}

fn repo_log(config: Option<&std::path::Path>, operation: &str, repository: &std::path::Path) -> OpLog {
    let data_dir = tu_app::Config::load(config).unwrap_or_default().0.data_dir();
    let mut log = OpLog::create(&data_dir, Category::Repository, operation);
    log.line(&format!("repository: {}", repository.display()));
    log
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

/// Lenovo catalog URL from the configuration (first `lenovo` repository) or the default.
fn catalog_url(config: Option<&std::path::Path>) -> Result<String, String> {
    Ok(Config::load(config)?.0.catalog_url())
}

fn prune(path: &std::path::Path, delete: bool, dry_run: bool, config: Option<&std::path::Path>) -> Result<i32, String> {
    let url = catalog_url(config)?;
    let mut repo = Repository::open(path)?;
    println!("\nChecking {} system catalog(s) for packages Lenovo no longer offers...", repo.systems().len());
    let report = repo.find_obsolete(&url, &UreqHttp::new());
    for f in &report.failed_systems {
        eprintln!("  problem: {f} (its packages were not judged)");
    }
    let targets: Vec<String> = report
        .obsolete
        .iter()
        .filter(|id| delete || repo.packages().iter().any(|p| &p.id == *id && p.status != "Archived"))
        .cloned()
        .collect();
    for id in &targets {
        if let Some(p) = repo.packages().iter().find(|p| &p.id == id) {
            let action = if delete { "delete " } else { "archive" };
            println!("  {action} {:<22} {:<16} {}", p.id, p.version, p.description);
        }
    }
    if targets.is_empty() {
        println!("  nothing to {}", if delete { "delete" } else { "archive" });
    } else if dry_run {
        println!("  dry run: no changes");
    } else {
        let mut log = repo_log(config, "prune", path);
        log.line(&format!("{}: {}", if delete { "delete" } else { "archive" }, targets.join(", ")));
        let n = if delete { repo.remove(&targets)? } else { repo.set(&targets, Some("Archived"), None)? };
        repo.save()?;
        println!("  {n} package(s) {}", if delete { "deleted" } else { "archived" });
    }
    Ok(if report.failed_systems.is_empty() { 0 } else { 1 })
}

/// Scheduled task name derived from the repository path.
fn task_name(path: &std::path::Path) -> String {
    let full = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    let tag: String = full.to_string_lossy().chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '_' }).collect();
    format!(r"\ThinkUpdate\Repo refresh {}", tag.trim_matches('_'))
}

fn schedule(path: &std::path::Path, every: Every, day: &str, time: &str, config: Option<&std::path::Path>) -> Result<i32, String> {
    let valid_time = time.len() == 5
        && time.as_bytes()[2] == b':'
        && time[..2].parse::<u8>().is_ok_and(|h| h < 24)
        && time[3..].parse::<u8>().is_ok_and(|m| m < 60);
    if !valid_time {
        return Err(format!("invalid --time {time:?}; expected HH:MM"));
    }
    let day = day.to_ascii_uppercase();
    if !["MON", "TUE", "WED", "THU", "FRI", "SAT", "SUN"].contains(&day.as_str()) {
        return Err(format!("invalid --day {day:?}; expected MON..SUN"));
    }
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let repo = std::path::absolute(path).map_err(|e| e.to_string())?;
    let mut command = format!(r#""{}" repo refresh "{}" --prune"#, exe.display(), repo.display());
    if let Some(c) = config {
        let c = std::path::absolute(c).map_err(|e| e.to_string())?;
        command.push_str(&format!(r#" --config "{}""#, c.display()));
    }
    if command.len() > 261 {
        return Err("the scheduled command line exceeds 261 characters (schtasks limit); use shorter paths".into());
    }
    let name = task_name(path);
    let mut args = vec!["/Create", "/TN", &name, "/TR", &command, "/RU", "SYSTEM", "/RL", "HIGHEST", "/ST", time, "/F"];
    match every {
        Every::Daily => args.extend(["/SC", "DAILY"]),
        Every::Weekly => args.extend(["/SC", "WEEKLY", "/D", &day]),
    }
    run_schtasks(&args)?;
    println!("Scheduled task {name}:\n  {command}");
    Ok(0)
}

fn run_schtasks(args: &[&str]) -> Result<(), String> {
    let root = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
    let exe = PathBuf::from(root).join("System32").join("schtasks.exe");
    let out = std::process::Command::new(exe).args(args).output().map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!(
            "schtasks failed: {} {}",
            String::from_utf8_lossy(&out.stdout).trim(),
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}
